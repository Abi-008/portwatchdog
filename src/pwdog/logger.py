"""Event logger: classify, persist to per-type JSONL files and SQLite, rotate, prune (Phase 5).

Every record the sensor emits (alert, packet, verified handshake, loader
status...) is classified into one of v1's four log categories and a severity:

  category  file                 holds
  scan      detected_scans.log   detection alerts (with severity high/medium/low)
  network   network_logs.log     raw per-packet records (only if raw_events)
  block     blocked_ips.log      enforcement: block/unblock/expiry (Phase 9 fills it)
  tool      tool_logs.log        sensor start/stop, loader status, errors

Each record is written twice:

  1. A JSON line in its category's file. Files rotate by size (`max_bytes`,
     keeping `backups` old copies: name.log.1 is the newest) so a scan storm
     can't fill the disk, and rotated copies older than `retention_days` are
     deleted.
  2. A row in SQLite `logs.db` (WAL mode), indexed by time, type and source,
     for queries (`python -m pwdog.logs`). Raw packet records stay out of the
     database unless `raw_events` is set: a busy link would bury the alerts.

Tamper evidence (ADR-0005, ADR-0016). Each row stores
`hash = SHA-256(prev_hash + "\n" + canonical JSON of the record)`, chaining it
to the row before. Editing, deleting or re-ordering any stored row breaks
every hash after it, and `python -m pwdog.logs verify` reports the first
break. Pruning old rows records the last pruned hash as the chain's new
anchor, so retention doesn't look like tampering. This shows that logs were
changed; it can't stop someone with write access from rewriting the whole
chain, which is what shipping logs off the host (a later phase) is for.

Safety. Log files and the database are created 0640 in a 0750 directory. Files
are opened with O_NOFOLLOW: if someone plants a symlink where a log file
should be, opening it fails instead of appending to whatever it points at.
Every SQL statement is parameterised. A write error never stops detection:
it is counted and reported once on stderr.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from pwdog.config_manager import LoggingConfig

GENESIS = "0" * 64
DB_NAME = "logs.db"
FILES = {
    "scan": "detected_scans.log",
    "network": "network_logs.log",
    "block": "blocked_ips.log",
    "tool": "tool_logs.log",
}

# Severity by alert type. High: an evasion attempt, or a probe whose only
# purpose is to steal data or bypass access control. Medium: reconnaissance
# that maps the host. Low: noisy but weak on its own.
SEVERITY = {
    "invalid_flags": "high",
    "tiny_fragment": "high",
    "fragment_overlap": "high",
    "dns_zone_transfer": "high",
    "http_spoof_header": "high",
    "http_recon_path": "high",
    "syn_scan": "medium",
    "fin_scan": "medium",
    "null_scan": "medium",
    "xmas_scan": "medium",
    "maimon_scan": "medium",
    "ack_scan": "medium",
    "slow_scan": "medium",
    "udp_scan": "medium",
    "udp_slow_scan": "medium",
    "http_path_sweep": "medium",
    "http_scanner_ua": "medium",
    "dns_version_probe": "medium",
    "dns_any_query": "low",
    "udp_traceroute": "low",
}
NETWORK_EVENTS = {"packet", "fragment", "verified", "udp", "unreach"}
BLOCK_EVENTS = {
    "block", "unblock", "loader_expired", "would_block", "block_refused",
    "enforcement_paused", "enforcement_resumed",
}  # fmt: skip
COMMIT_EVERY = 200  # rows; or once a second via flush()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY,
    wall      REAL NOT NULL,
    category  TEXT NOT NULL,
    severity  TEXT NOT NULL,
    type      TEXT NOT NULL,
    src       TEXT,
    record    TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_wall ON events (wall);
CREATE INDEX IF NOT EXISTS events_type ON events (type, wall);
CREATE INDEX IF NOT EXISTS events_src  ON events (src, wall);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class LogSetupError(Exception):
    """The log directory or database can't be used safely."""


def classify(record: dict[str, object]) -> tuple[str, str, str]:
    """(category, severity, type) for one sensor record."""
    event = str(record.get("event", "unknown"))
    if event == "alert":
        kind = str(record.get("type", "unknown"))
        return "scan", SEVERITY.get(kind, "medium"), kind
    if event == "reputation":  # a source's profile changed level (Phase 6)
        to = str(record.get("to", "medium"))
        return "scan", to if to in ("low", "medium", "high") else "medium", "reputation_change"
    if event in NETWORK_EVENTS:
        return "network", "info", event
    if event in BLOCK_EVENTS:
        return "block", "info", event
    return "tool", "info", event


def canonical(record: dict[str, object]) -> str:
    """One stable byte form per record, so its hash is reproducible."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def chain_hash(prev: str, record_json: str) -> str:
    return hashlib.sha256(f"{prev}\n{record_json}".encode()).hexdigest()


def prepare_dir(path: Path) -> Path:
    """Create the log directory 0750, and refuse one that others could tamper with."""
    path.mkdir(mode=0o750, parents=True, exist_ok=True)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise LogSetupError(f"{path} is not a real directory")
    if st.st_mode & 0o002:
        raise LogSetupError(f"{path} is world-writable: anyone could replace the logs")
    if st.st_uid != os.geteuid():
        raise LogSetupError(f"{path} is owned by uid {st.st_uid}, not us ({os.geteuid()})")
    return path


def _open_append(path: Path) -> int:
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(path, flags, 0o640)


class RotatingFile:
    """Append-only JSON-lines file that rotates by size: name.log -> name.log.1 -> ..."""

    def __init__(self, path: Path, max_bytes: int, backups: int) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.backups = backups
        self.fd = _open_append(path)
        self.size = os.fstat(self.fd).st_size

    def write(self, line: str) -> None:
        data = (line + "\n").encode()
        if self.size and self.size + len(data) > self.max_bytes:
            self.rotate()
        os.write(self.fd, data)
        self.size += len(data)

    def rotate(self) -> None:
        os.close(self.fd)
        for i in range(self.backups - 1, 0, -1):
            older = self.path.with_name(f"{self.path.name}.{i}")
            if older.exists():
                os.replace(older, self.path.with_name(f"{self.path.name}.{i + 1}"))
        os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))
        self.fd = _open_append(self.path)
        self.size = 0

    def close(self) -> None:
        os.close(self.fd)


@dataclass
class Counters:
    written: int = 0
    errors: int = 0
    pruned_rows: int = 0
    pruned_files: int = 0


class EventLog:
    def __init__(self, config: LoggingConfig) -> None:
        self.cfg = config
        self.dir = prepare_dir(Path(config.dir))
        self.counters = Counters()
        self._warned = False
        self.files = {
            cat: RotatingFile(self.dir / name, config.max_bytes, config.backups)
            for cat, name in FILES.items()
        }
        db_path = self.dir / DB_NAME
        try:
            os.close(_open_append(db_path))  # create 0640 before sqlite does (0644)
            self.db = sqlite3.connect(db_path, isolation_level="DEFERRED")
            self.db.executescript(SCHEMA)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            row = self.db.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            anchor = self.db.execute("SELECT value FROM meta WHERE key='anchor'").fetchone()
        except (OSError, sqlite3.Error) as exc:
            raise LogSetupError(f"cannot open {db_path}: {exc}") from exc
        self.last_hash = row[0] if row else (anchor[0] if anchor else GENESIS)
        self._pending = 0

    def write(self, record: dict[str, object]) -> None:
        category, severity, kind = classify(record)
        if category == "network" and not self.cfg.raw_events:
            return
        rec = dict(record)
        rec.setdefault("wall", round(time.time(), 3))
        rec["category"] = category
        rec["severity"] = severity
        body = canonical(rec)
        digest = chain_hash(self.last_hash, body)
        try:
            self.db.execute(
                "INSERT INTO events (wall, category, severity, type, src, record, prev_hash,"
                " hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (rec["wall"], category, severity, kind, rec.get("src"), body,
                 self.last_hash, digest),
            )  # fmt: skip
            self.last_hash = digest
            self.files[category].write(canonical(rec | {"hash": digest}))
            self.counters.written += 1
            self._pending += 1
            if self._pending >= COMMIT_EVERY:
                self.flush()
        except (OSError, sqlite3.Error) as exc:
            self._error(exc)

    def flush(self) -> None:
        if self._pending:
            try:
                self.db.commit()
            except sqlite3.Error as exc:
                self._error(exc)
            self._pending = 0

    def prune(self, now: float | None = None) -> None:
        """Delete rows and rotated files older than `retention_days`."""
        horizon = (time.time() if now is None else now) - self.cfg.retention_days * 86400
        try:
            self.flush()
            last = self.db.execute(
                "SELECT hash FROM events WHERE wall < ? ORDER BY id DESC LIMIT 1", (horizon,)
            ).fetchone()
            if last:
                # The chain keeps verifying: its new start is the last pruned hash.
                cur = self.db.execute("DELETE FROM events WHERE wall < ?", (horizon,))
                self.db.execute(
                    "INSERT INTO meta (key, value) VALUES ('anchor', ?)"
                    " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (last[0],),
                )
                self.db.commit()
                self.counters.pruned_rows += cur.rowcount
        except sqlite3.Error as exc:
            self._error(exc)
        for name in FILES.values():
            for old in self.dir.glob(f"{name}.*"):
                try:
                    if old.is_file() and old.stat().st_mtime < horizon:
                        old.unlink()
                        self.counters.pruned_files += 1
                except OSError as exc:
                    self._error(exc)

    def close(self) -> None:
        self.flush()
        for f in self.files.values():
            f.close()
        self.db.close()

    def _error(self, exc: Exception) -> None:
        self.counters.errors += 1
        if not self._warned:  # once: a full disk must not flood stderr too
            print(f"pwdog: log write failed, detection continues: {exc}", file=sys.stderr)
            self._warned = True

    def __enter__(self) -> EventLog:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def verify_chain(db: sqlite3.Connection) -> tuple[bool, int, str]:
    """(ok, rows checked, message). Recomputes every hash in id order."""
    anchor = db.execute("SELECT value FROM meta WHERE key='anchor'").fetchone()
    prev = anchor[0] if anchor else GENESIS
    n = 0
    for row_id, record, prev_hash, digest in db.execute(
        "SELECT id, record, prev_hash, hash FROM events ORDER BY id"
    ):
        if prev_hash != prev:
            return False, n, f"row {row_id}: chain broken (a row before it was removed or edited)"
        if chain_hash(prev, record) != digest:
            return False, n, f"row {row_id}: contents do not match its hash (edited)"
        prev = digest
        n += 1
    return True, n, f"{n} rows, chain intact"
