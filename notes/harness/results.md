# Harness results: Phase 5 event logger

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP), sensor in `alert_only` mode with the
default config, started with `make run-log` from the repo root so the
logger wrote to `./logs`. Same 19 scenarios and lab services as Phase 4
(`scripts/dns_listener.py` on :8053, `python3 -m http.server 8080`).
Manifest: `run.json`. Scored with `make score`; the harness was driven from
pwdog-dev over SSH. Detection is unchanged by the logger: 19/19 again.

| scenario | expected | sensor raised | result |
|---|---|---|---|
| slow | slow_scan | slow_scan | PASS |
| frag | syn_scan, tiny_fragment | syn_scan, tiny_fragment | PASS |
| overlap | fragment_overlap | fragment_overlap | PASS |
| syn | syn_scan | syn_scan | PASS |
| fin | fin_scan | fin_scan | PASS |
| null | null_scan | null_scan | PASS |
| xmas | xmas_scan | xmas_scan | PASS |
| ack | ack_scan | ack_scan | PASS |
| maimon | maimon_scan | maimon_scan | PASS |
| connect | syn_scan | syn_scan | PASS |
| invalid | invalid_flags | invalid_flags | PASS |
| dns_axfr | dns_zone_transfer | dns_zone_transfer | PASS |
| dns_any | dns_any_query | dns_any_query | PASS |
| dns_version | dns_version_probe | dns_version_probe | PASS |
| dirb | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | PASS |
| nikto | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | PASS |
| nse | http_scanner_ua | http_scanner_ua | PASS |
| spoof | http_spoof_header | http_spoof_header | PASS |
| benign | none | none | PASS |

19/19 scenarios passed

## Logger checks (on this run's real data)

| check | result |
|---|---|
| `make logs`: verify | `OK: 59 rows, chain intact` (57 alerts + `started` + `stopped`) |
| Every alert stored | 57 alert lines in `sensor.jsonl`, 57 `scan` rows in `logs.db`; per-type counts identical for all 17 types; each alert matched to its row by `wall` + `type`, 0 missing |
| `detected_scans.log` | 57 lines = 57 scan rows; `tool_logs.log` 2 lines (start, stop); `network_logs.log` and `blocked_ips.log` empty (no raw events, no enforcement yet) |
| Severity classes | high: recon paths, tiny fragments, overlaps, invalid flags, spoofed header, AXFR; medium: port scans, path sweeps, slow scan, scanner UA, version probe; low: ANY |
| Permissions | `logs/` 0750; every file (`*.log`, `logs.db`, `-wal`, `-shm`) 0640 |
| Tamper: edit | Copy of `logs.db`, row 39 (`dns_zone_transfer`) `src` changed 10.10.10.20 to 10.10.10.99: `TAMPERED: row 39: contents do not match its hash (edited)`, exit 1. The live database still verified OK |
| Tamper: delete | Copy with row 30 deleted: `TAMPERED: row 31: chain broken (a row before it was removed or edited)`, exit 1 |
| Tamper: truncate | Copy with the newest 2 rows deleted: `OK: 57 rows, chain intact`. Not detected, as ADR-0016 states: a hash chain proves the rows it has are unaltered, not that none were cut from the end. Needs the head hash kept off the host (planned with log shipping) |
| Rotation | Sensor re-run with `max_bytes` 65536, `backups` 3, `raw_events` on, `dir` /tmp/pwdog-rot, scenarios `syn,fin,dirb`: `network_logs.log` plus `.1`, `.2`, `.3`, each under 64 KiB (65352 to 65376 bytes); older copies dropped as configured. Rotated files 0640. Database: 6012 rows (5035 packets, 961 verified handshakes, 14 alerts, start/stop), chain intact |
| Retention | Not exercised live (needs 30-day-old data); covered by `test_prune_keeps_chain_verifiable` and `test_prune_removes_old_rotated_files` |

Note from the rotation run: with `raw_events` on, the database grew to
3.2 MB for about 6000 events from three short scans, while the files stayed
capped by rotation. The database itself has no size cap, only time-based
retention, which is why `raw_events` defaults to off.
