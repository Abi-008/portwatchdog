# Harness results: Phase 8 control channel

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP), sensor in `alert_only` mode with the
default config (`make run-log`), control socket enabled (`run/pwdog.sock`).
Same 19 scenarios and lab services as Phase 4-7. Manifest: `run.json`.
Scored with `make score`; the harness was driven from pwdog-dev over SSH.
`pwdog.ctl` was queried every 30 s throughout the run.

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

## Control channel checks

| check | result |
|---|---|
| Live queries during the run | `ctl status` / `ctl top` every 30 s answered throughout; alerts rose 0 → 1 (slow_scan, medium, score 30) → 12 (high, 100) → 36 → 54 (verified) → 57; packets to 51050, flows 7719 |
| `ctl profile 10.10.10.20` | Matches `attacker_profiles.json` field by field (alerts, scan_counts, reputation, identity, peak_score, ports, ttls, windows, geo, first_seen); `make profiles` agrees: high, 100.0, 57 alerts, verified |
| Permissions | Socket `srw-rw----` (0660), `run/` `drwxr-x---` (0750) |
| Hostile input (raw socket) | not JSON → "not JSON"; `[1,2,3]` → "request must be a JSON object"; unknown cmd → "unknown command; known: ping, profile, reload, status, top"; extra key `exec` → "unknown field(s): exec"; `top` n = `"10; rm -rf /"` or 10**9 → "bad n: n must be an integer 1-100"; `profile` ip = `"1.2.3.4; reboot"` → "bad ip: … does not appear to be an IPv4 or IPv6 address". The sensor kept running after every one |
| Same connection after garbage | Garbage line, then a valid ping on the same connection: ping answered |
| Oversized request | 10 KB line → "request too long", connection closed (by design) |
| Connection limit | 20 parallel connections: 16 pong, 4 refused (`max_clients` 16); `status` showed "control refusals 8" across tests and `tool_logs.log` has `control_refused` / "too many clients" |
| Live reload | allowlist edit → "applied ['allowlist']; needs restart: nothing"; `flow_table` edit → "applied nothing; needs restart: ['flow_table']"; `SIGHUP` → `config_reload` by "SIGHUP", applied allowlist |
| Bad config reload | `0.0.0.0/0` allowlist + `max_flows` -5 → "config not reloaded, old one kept: …" listing both problems, exit 1, audited `config_reload ok false`; `status` still works. Config restored and reloaded afterwards |
| Detection after the abuse | Kali `hping3 -S -F -p 82` raised a new `invalid_flags` alert (57 → 58) |
| kill -9 | Leaves a stale `run/pwdog.sock`; `ctl ping` → "no sensor is running (nothing answers on run/pwdog.sock)", exit 2. Restarting the sensor replaced the stale socket: `control_listening`, ping answered, new XDP prog id 348 |
| Second sensor | (fixed code) exits 2 with "another sensor is already answering on run/pwdog.sock"; the loader never starts, XDP prog id stays 348, the first sensor still answers |
| Clean stop | SIGINT: `stopped` event, `run/pwdog.sock` removed, XDP detached |

## Lab findings fixed

**A second sensor reached the privileged loader before the duplicate
check.** The control socket was claimed after the loader started, so a
second `make run` first tried to attach XDP and died with "XDP attach …
Device or resource busy (need CAP_NET_ADMIN)", a misleading message. The
first sensor was unharmed, but a second privileged process should never
start for a request that is going to be refused. The socket is now claimed
before the loader starts, and closed again if the loader fails (commit
aa10ab5). Test: `test_duplicate_sensor_stops_before_starting_the_loader`.

**`pwdog-ctl` could not reach the sensor when config.json was broken.**
`ctl` loaded the full config only to find the socket path, so a bad value
anywhere (here `max_flows` -5) made it fail before connecting, exactly
when an operator needs `ctl reload` to see the sensor's own error. It now
falls back to the raw `control.socket` value (or the default) and warns
(commit 8698d2f). Test:
`test_cli_reaches_the_sensor_even_when_the_config_file_is_broken`.
