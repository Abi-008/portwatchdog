"""Desktop notifier: pop up alerts in the user's desktop session (Phase 7).

    python -m pwdog.notifier --config config/config.json

v1's notifier ran inside the root-owned engine. To reach the desktop it found
the logged-in GUI user, set DISPLAY and XDG_RUNTIME_DIR, and ran notify-send
as that user: a root process reaching into a user session, building its
environment by hand. v2 turns that around (ADR-0018):

* The notifier is its own small process that runs AS the desktop user, inside
  their session (a systemd --user service, or a terminal). It inherits the
  session's D-Bus address, so nothing is impersonated or guessed.
* It reads alerts from the sensor's log database, read-only (SQLite
  mode=ro), the same way `python -m pwdog.logs` does. The sensor doesn't know
  the notifier exists: a stuck desktop can't slow detection, and the
  notifier holds no capability and needs no network (its user unit forbids
  every socket family except AF_UNIX).

What pops up (rows with category 'scan', newer than when it started):

* An alert at or above `min_severity`, and any reputation change upward.
* At most one alert pop-up per source per `source_cooldown` seconds. Alerts
  held back meanwhile are summed up in one pop-up when the cooldown ends:
  "10.10.10.20: 12 more alerts (fin scan, null scan, ...)".
* At most `max_per_minute` pop-ups in total; past that, one "N alerts not
  shown" pop-up per minute. A scan storm must not bury the desktop: that is
  itself a way to hide the alert that matters.
* A rise to high reputation is never held back by the per-source cooldown,
  and neither is the first high-severity alert of each type from a source
  (a port scan followed by a spoofed-header attack shows both). A summary
  that holds back any high-severity alert is itself urgent.

Pop-up text is built only from fields this project produced and validated:
the alert type (looked up in a fixed table), the source address (parsed),
counts, severity and score. Never the alert's reason, HTTP path, User-Agent
or DNS name: those are attacker-controlled, and notification servers render
a markup subset (<b>, <a href=...>), so they could forge text or links. The
text is escaped as well, as a second layer.

No desktop? If there's no session bus or no notify-send, the notifier says
so once and prints each pop-up as a line on stdout instead.
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import FrameType
from typing import Any

from pwdog.config_manager import DEFAULT_PATH, ConfigError, ConfigManager, NotifierConfig
from pwdog.logger import DB_NAME

APP_NAME = "PortWatchdog"
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
MAX_SOURCES = 1024  # per-source cooldown state, LRU
MAX_BATCH = 500  # rows read per poll
MAX_TEXT = 200

# Human names for every alert type the detectors emit. Anything not listed is
# shown as a sanitised identifier, never as free text.
TYPE_NAMES = {
    "syn_scan": "SYN scan",
    "fin_scan": "FIN scan",
    "null_scan": "NULL scan",
    "xmas_scan": "Xmas scan",
    "maimon_scan": "Maimon scan",
    "ack_scan": "ACK scan",
    "invalid_flags": "Impossible TCP flags",
    "slow_scan": "Slow scan",
    "udp_scan": "UDP port scan",
    "udp_slow_scan": "Slow UDP port scan",
    "udp_traceroute": "Traceroute (UDP)",
    "tiny_fragment": "Tiny-fragment evasion",
    "fragment_overlap": "Overlapping-fragment evasion",
    "dns_zone_transfer": "DNS zone transfer attempt",
    "dns_any_query": "DNS ANY query",
    "dns_version_probe": "DNS version probe",
    "http_scanner_ua": "Scanner User-Agent",
    "http_recon_path": "Probe for sensitive web paths",
    "http_path_sweep": "Web path sweep",
    "http_spoof_header": "Spoofed client-IP header",
}
_IDENT = re.compile(r"[^a-z0-9_]")


def type_name(kind: object) -> str:
    if isinstance(kind, str) and kind in TYPE_NAMES:
        return TYPE_NAMES[kind]
    return _IDENT.sub("", str(kind).lower())[:40].replace("_", " ") or "alert"


def safe(text: str) -> str:
    """Escape for notification markup and cap the length."""
    return html.escape(text[:MAX_TEXT], quote=True)


def _src(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(value))  # type: ignore[arg-type]
    except ValueError:
        return None


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _num(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


@dataclass(frozen=True)
class Popup:
    summary: str
    body: str
    urgency: str  # low | normal | critical
    sound: bool = False


def describe_alert(rec: dict[str, Any]) -> Popup | None:
    """One alert record -> pop-up, from validated fields only."""
    src = _src(rec.get("src"))
    if src is None:
        return None
    severity = rec.get("severity") if rec.get("severity") in SEVERITY_RANK else "medium"
    parts = []
    ports = _int(rec.get("distinct_ports"))
    sample = rec.get("sample_ports")
    if ports:
        shown = [p for p in sample if _int(p) is not None][:5] if isinstance(sample, list) else []
        more = ", …" if ports > len(shown) else ""
        listed = f" ({', '.join(str(p) for p in shown)}{more})" if shown else ""
        parts.append(f"{ports} port{'s' if ports != 1 else ''}{listed}")
    parts.append(f"{severity} severity")
    if rec.get("identity") in ("verified", "unverified"):
        parts.append(f"address {rec['identity']}")
    score = _num(rec.get("threat_score"))
    if score is not None:
        parts.append(f"threat score {score:.0f}")
    return Popup(
        summary=safe(f"{type_name(rec.get('type'))} from {src}"),
        body=safe(" · ".join(parts)),
        urgency="critical" if severity == "high" else "normal",
        sound=severity == "high",
    )


def describe_reputation(rec: dict[str, Any]) -> Popup | None:
    src = _src(rec.get("src"))
    to = rec.get("to")
    if src is None or to not in ("medium", "high"):
        return None
    score = _num(rec.get("threat_score"))
    identity = rec.get("identity") if rec.get("identity") in ("verified", "unverified") else "?"
    body = f"threat score {score:.0f} · address {identity}" if score is not None else ""
    return Popup(
        summary=safe(f"{src} is now {to} risk"),
        body=safe(body),
        urgency="critical" if to == "high" else "normal",
        sound=to == "high",
    )


def _duration(seconds: int) -> str:
    if seconds >= 3600 and seconds % 3600 == 0:
        return f"{seconds // 3600} h"
    if seconds >= 60:
        return f"{seconds // 60} min"
    return f"{seconds} s"


def describe_block(rec: dict[str, Any]) -> Popup | None:
    """A block (or would-block) decision -> pop-up. Unblocks and expiries stay quiet."""
    src = _src(rec.get("src"))
    ttl = _int(rec.get("ttl"))
    if src is None or ttl is None or ttl <= 0:
        return None
    by = "automatically" if rec.get("by") == "auto" else "by an operator"
    if rec.get("event") == "block":
        return Popup(safe(f"Blocked {src} for {_duration(ttl)}"),
                     safe(f"blocked {by} · threat score {_num(rec.get('threat_score')) or 0:.0f}"
                          " · undo: pwdog.ctl unblock"), "critical", sound=True)  # fmt: skip
    if rec.get("event") == "would_block":
        return Popup(safe(f"Would block {src} ({_duration(ttl)})"),
                     safe("alert_only mode: nothing was blocked"), "normal")  # fmt: skip
    return None


@dataclass
class _Source:
    last_shown: float
    held: int = 0
    held_types: list[str] = field(default_factory=list)
    held_high: bool = False
    high_types: set[str] = field(default_factory=set)  # high-severity types already shown


class Policy:
    """Decides which pop-ups to show: per-source cooldown, global rate cap, summaries."""

    def __init__(self, cfg: NotifierConfig) -> None:
        self.cfg = cfg
        self.min_rank = SEVERITY_RANK[cfg.min_severity]
        self.sources: OrderedDict[str, _Source] = OrderedDict()
        self.shown: list[float] = []  # times of pop-ups in the last minute
        self.suppressed = 0
        self.suppressed_at: float | None = None

    def _rate_ok(self, now: float) -> bool:
        self.shown = [t for t in self.shown if now - t < 60.0]
        return len(self.shown) < self.cfg.max_per_minute

    def _emit(self, popup: Popup, now: float, out: list[Popup], forced: bool = False) -> None:
        if not forced and not self._rate_ok(now):
            self.suppressed += 1
            return
        self.shown.append(now)
        out.append(popup)

    def feed(self, category: str, rec: dict[str, Any], now: float) -> list[Popup]:
        out: list[Popup] = []
        if category == "block":  # Phase 9: the sensor acted (or would have)
            popup = describe_block(rec)
            if popup is not None:
                self._emit(popup, now, out, forced=rec.get("event") == "block")
            return out
        if category != "scan":
            return out
        if rec.get("event") == "reputation":
            popup = describe_reputation(rec)
            if popup is not None:
                # A rise to high is the one thing a storm must never hide.
                self._emit(popup, now, out, forced=rec.get("to") == "high")
            return out
        if rec.get("event") != "alert":
            return out
        severity = rec.get("severity") if rec.get("severity") in SEVERITY_RANK else "medium"
        if SEVERITY_RANK[severity] < self.min_rank:
            return out
        popup = describe_alert(rec)
        if popup is None:
            return out
        src = _src(rec.get("src")) or ""
        kind = type_name(rec.get("type"))
        state = self.sources.get(src)
        new_high = severity == "high" and (state is None or kind not in state.high_types)
        if (
            state is not None
            and now - state.last_shown < self.cfg.source_cooldown
            and not new_high  # a new kind of serious attack is news, cooldown or not
        ):
            state.held += 1
            state.held_high |= severity == "high"
            if kind not in state.held_types and len(state.held_types) < 5:
                state.held_types.append(kind)
            return out
        if state is None:
            state = self.sources[src] = _Source(last_shown=now)
            while len(self.sources) > MAX_SOURCES:
                self.sources.popitem(last=False)
        self.sources.move_to_end(src)
        state.last_shown = now
        if severity == "high" and len(state.high_types) < len(TYPE_NAMES):
            state.high_types.add(kind)
        self._emit(popup, now, out)
        return out

    def tick(self, now: float) -> list[Popup]:
        """Summaries of held-back alerts whose cooldown ended, and of rate-capped ones."""
        out: list[Popup] = []
        for src, state in list(self.sources.items()):
            if state.held and now - state.last_shown >= self.cfg.source_cooldown:
                kinds = ", ".join(state.held_types)
                body = f"{state.held} more alert{'s' if state.held != 1 else ''}: {kinds}"
                urgency = "critical" if state.held_high else "normal"
                state.held, state.held_types, state.last_shown = 0, [], now
                state.held_high = False
                popup = Popup(safe(f"{src}: still scanning"), safe(body), urgency)
                self._emit(popup, now, out)
        if self.suppressed and (self.suppressed_at is None or now - self.suppressed_at >= 60.0):
            n, self.suppressed, self.suppressed_at = self.suppressed, 0, now
            text = f"{n} alert{'s' if n != 1 else ''} not shown (rate limit). See: make logs"
            self.shown.append(now)
            out.append(Popup(safe("PortWatchdog: alert storm"), safe(text), "critical"))
        return out


# --------------------------------------------------------------------------- output


def session_bus_available(env: dict[str, str] | None = None) -> bool:
    env = dict(os.environ) if env is None else env
    if env.get("DBUS_SESSION_BUS_ADDRESS"):
        return True
    runtime = env.get("XDG_RUNTIME_DIR")
    return bool(runtime) and os.path.exists(os.path.join(runtime, "bus"))


# Sound players, first found wins. Both take the file as their only argument.
# paplay comes with PulseAudio (pulseaudio-utils); Ubuntu 24.04 and other
# PipeWire desktops ship pw-play instead and may not have paplay at all, in
# which case sound was silently off on the very platform this targets.
SOUND_PLAYERS = ("paplay", "pw-play")


def find_player() -> str | None:
    for name in SOUND_PLAYERS:
        if path := shutil.which(name):
            return path
    return None


class Desktop:
    """Shows pop-ups with notify-send (argv list, no shell) and plays a sound
    with paplay or pw-play."""

    def __init__(self, cfg: NotifierConfig, log: Callable[[str], None]) -> None:
        self.cfg = cfg
        self.log = log
        self.notify_send = shutil.which("notify-send")
        self.player = find_player() if cfg.sound else None
        self.sound_file = cfg.sound_file if cfg.sound and os.path.isfile(cfg.sound_file) else None
        self.console = not (self.notify_send and session_bus_available())
        self.failures = 0
        self._players: list[subprocess.Popen[bytes]] = []
        if self.console:
            why = "no notify-send" if not self.notify_send else "no desktop session bus"
            log(f"pwdog-notifier: {why}; printing alerts here instead of popping them up")
        elif cfg.sound and not (self.player and self.sound_file):
            log(f"pwdog-notifier: sound off (no paplay/pw-play, or {cfg.sound_file} missing)")

    def show(self, popup: Popup) -> None:
        if self.console:
            print(json.dumps({"notify": popup.summary, "body": popup.body,
                              "urgency": popup.urgency}), flush=True)  # fmt: skip
            return
        argv = [
            str(self.notify_send),
            f"--app-name={APP_NAME}",
            f"--urgency={popup.urgency}",
            "--icon=security-high" if popup.urgency == "critical" else "--icon=security-medium",
            f"--expire-time={self.cfg.expire_ms}",
            "--",  # summary and body can never be read as options
            popup.summary,
            popup.body,
        ]
        try:
            res = subprocess.run(argv, timeout=5, capture_output=True, check=False)  # noqa: S603
            if res.returncode != 0:
                raise OSError(res.stderr.decode(errors="replace").strip()[:200])
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.failures += 1
            if self.failures == 1:
                self.log(f"pwdog-notifier: notify-send failed ({exc}); will keep trying")
            return
        if popup.sound and self.player and self.sound_file:
            self._players = [p for p in self._players if p.poll() is None]
            if len(self._players) < 2:  # never stack up sounds
                self._players.append(
                    subprocess.Popen(  # noqa: S603
                        [self.player, self.sound_file],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                )


# --------------------------------------------------------------------------- reader


class Reader:
    """Follows the log database read-only, from where it stood at start."""

    def __init__(self, log_dir: Path, from_start: bool = False) -> None:
        self.path = log_dir / DB_NAME
        self.db: sqlite3.Connection | None = None
        self.last_id: int | None = 0 if from_start else None

    def _open(self) -> bool:
        if self.db is not None:
            return True
        if not self.path.is_file():
            return False
        self.db = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)
        if self.last_id is None:  # don't replay history: only what happens from now on
            row = self.db.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()
            self.last_id = int(row[0])
        return True

    def poll(self) -> list[tuple[str, dict[str, Any]]]:
        try:
            if not self._open():
                return []
            assert self.db is not None and self.last_id is not None  # noqa: S101
            rows = self.db.execute(
                "SELECT id, category, severity, record FROM events WHERE id > ? "
                "ORDER BY id LIMIT ?",
                (self.last_id, MAX_BATCH),
            ).fetchall()
        except sqlite3.Error:
            self.close()  # database busy or replaced: reopen next time
            return []
        out = []
        for row_id, category, severity, record in rows:
            self.last_id = row_id
            try:
                rec = json.loads(record)
            except ValueError:
                continue
            if isinstance(rec, dict):
                rec["severity"] = severity  # the logger's classification, not the record's
                out.append((category, rec))
        return out

    def close(self) -> None:
        if self.db is not None:
            self.db.close()
            self.db = None


def run(config_path: Path, from_start: bool = False, once: bool = False) -> int:
    try:
        cfg = ConfigManager(config_path).get_config()
    except ConfigError as exc:
        print(f"pwdog-notifier: {exc}", file=sys.stderr)
        return 2
    if not cfg.notifier.enabled:
        print("pwdog-notifier: disabled in config (notifier.enabled)", file=sys.stderr)
        return 0

    def log(msg: str) -> None:
        print(msg, file=sys.stderr, flush=True)

    desktop = Desktop(cfg.notifier, log)
    policy = Policy(cfg.notifier)
    reader = Reader(Path(cfg.logging.dir), from_start)
    stop = False

    def on_signal(signum: int, frame: FrameType | None) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    log(f"pwdog-notifier: watching {reader.path}")
    interval = cfg.notifier.poll_ms / 1000.0
    while not stop:
        now = time.monotonic()
        for category, rec in reader.poll():
            for popup in policy.feed(category, rec, now):
                desktop.show(popup)
        for popup in policy.tick(now):
            desktop.show(popup)
        if once:
            break
        time.sleep(interval)
    reader.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pwdog-notifier", description=__doc__.split("\n")[0])
    ap.add_argument("--config", type=Path, default=DEFAULT_PATH)
    ap.add_argument("--from-start", action="store_true", help="also show alerts already logged")
    ap.add_argument("--once", action="store_true", help="read what's there, show it, and exit")
    args = ap.parse_args(argv)
    return run(args.config, args.from_start, args.once)


if __name__ == "__main__":
    sys.exit(main())
