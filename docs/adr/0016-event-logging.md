# ADR-0016: Events are classified, written to rotating JSONL files and a hash-chained SQLite database; logging failures never stop detection

- Status: accepted (2026-12-09)
- Replaces in v1: `logger.py` (four log files + SQLite `logs.db`, size rotation, retention, plain inserts)

## Context

v1 already had the right outputs: per-type log files, a SQLite database,
size-based rotation and age-based retention. What it lacked was any way to
tell whether the records had been changed, protection against the classic
log-file attacks (symlink planting, world-writable log directories), and a
rule for what happens when logging fails. On a sensor, the log is the
evidence chain that ADR-0005 promises for every block.

## Decision

- **Classification.** Every emitted record gets a category with v1's four
  files: `scan` → `detected_scans.log`, `network` → `network_logs.log`,
  `block` → `blocked_ips.log`, `tool` → `tool_logs.log`. Alerts also get a
  severity:
  - **high**: evasion or an attempt to steal data or bypass access control
    (`invalid_flags`, `tiny_fragment`, `fragment_overlap`,
    `dns_zone_transfer`, `http_spoof_header`, `http_recon_path`);
  - **medium**: mapping the host (port scans, `slow_scan`, path sweeps,
    scanner User-Agents, version probes);
  - **low**: `dns_any_query`.
- **Two sinks.** JSON lines in the category file, and a row in SQLite
  (`events`: wall time, category, severity, type, source, record JSON),
  indexed on time, type and source. Per-packet records go to neither unless
  `logging.raw_events` is set, because a busy link would bury the alerts.
- **Tamper evidence.** `hash = SHA-256(prev_hash + "\n" + canonical record)`,
  stored per row and on each file line. `python -m pwdog.logs verify`
  recomputes the chain and names the first edited or missing row. Retention
  stores the last pruned hash as the chain's anchor, so pruning isn't
  mistaken for tampering.
- **Rotation and retention.** Files rotate at `max_bytes` (10 MiB) keeping
  `backups` (5) copies. Rows and rotated files older than `retention_days`
  (30) are deleted at start-up and hourly.
- **Hardening.** Directory 0750, files and database 0640. Refuse a
  world-writable, foreign-owned or symlinked directory. Open files with
  `O_NOFOLLOW`. Parameterised SQL only. The query tool opens the database
  read-only (`mode=ro`).
- **Failure rule.** If the log directory or database can't be opened safely
  at start-up, the sensor exits (fail closed, like ADR-0006). A write error
  later is counted and reported once on stderr, and detection continues:
  losing a log line is bad, but going blind to an ongoing scan is worse.
- **Batching.** Commits every 200 rows or every second. A crash loses at most
  a second of database rows; the JSONL files are written immediately.

## Consequences

- The chain shows edits, deletions and reordering. It can't stop an
  attacker with write access from rebuilding the whole chain, or from
  dropping the newest rows (truncation). Defending against that needs the
  records copied off the host (remote syslog or a signed checkpoint); that's
  recorded for the service phase.
- Severity is a fixed table here. The attacker profiler (Phase 6) scores
  sources, not single events.
- The default log directory is `logs/` under the working directory. The
  systemd unit (Phase 10) moves it to a `StateDirectory`.

## Verified by

`tests/test_logger.py`: classification; files and database; private
permissions; rotation; symlinked file or directory and world-writable
directory refused; chain edit/delete detection; chain across restarts and
across pruning; old-file pruning; write errors don't raise; read-only,
injection-safe query CLI. Plus the kernel end-to-end test (a real alert
lands in `logs.db` and the file, and the chain verifies) and the lab
harness run, checked with `make logs`.
