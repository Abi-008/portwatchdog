# Harness results: Phase 6 attacker profiler

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP), sensor in `alert_only` mode with the
default config, `make run-log` from the repo root with an empty `logs/`
(no `attacker_profiles.json`). GeoIP: DB-IP Lite City + ASN, 2026-12
editions, fetched with `make geoip`. Same 19 scenarios and lab services as
Phase 4/5. Manifest: `run.json`. Scored with `make score`; the harness was
driven from pwdog-dev over SSH. This is run 2, after the two lab fixes
below; run 1 also scored 19/19.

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

## Profiler checks (on this run's real data)

| check | result |
|---|---|
| GeoIP lookups | 8.8.8.8: US, Mountain View, California, AS15169 Google LLC. 1.1.1.1: AU, Sydney, New South Wales, AS13335 Cloudflare. 10.10.10.20: `{"scope": "private"}`, no location invented. No warnings |
| `started` record | `"profiles": 0`, `"geoip": "DBIP-City-Lite 2026-12-01 + DBIP-ASN-Lite (compat=GeoLite2-ASN) 2026-12-01"` |
| Profile count | 1 (10.10.10.20), 0 evictions |
| Reputation | `high`, threat score 100.0 (capped), peak 100.0 |
| scan_counts | Identical to the per-type alert counts in `sensor.jsonl`: 57 alerts, 17 types. `scans` keeps the newest 50 (`history`) |
| Reputation events | 2: low to medium on `slow_scan` (30.0, first of its kind), medium to high on `tiny_fragment` (90.0). No demotions during the run |
| Identity | `verified` at the `dns_axfr` scenario: `dig AXFR` runs over TCP, the first completed handshake from Kali. (The `connect` scan hits closed ports 101-400, so it completes none; `dirb`, `nikto` and `benign` add more later.) 9981 `verified` events in the run |
| Geo | `{"scope": "private"}` |
| os_hint | initial TTL 64, 0 hops, "Linux, macOS or BSD", confidence low; tool hint "crafted packets: TTL varies per probe (a real stack uses one)": 24 distinct TTLs from 37 to 64 (nmap's raw probes randomise TTL, Kali's own stack sends 64). Windows seen: 512, 1024 (crafted), 64240 (Linux stack) |
| Store file | `logs/attacker_profiles.json` 0640 in a 0750 `logs/` |
| Restart | Sensor restarted on the same store: `started` reports `"profiles": 1`; `profiles show` gives the same 57 alerts, high, verified, 100.0 |

## Lab findings fixed (run 1)

1. **Reputation flapped on a threshold.** `slow_scan` scores 15 x 2 (first
   of its kind) = 30, exactly `medium_score`. On the next save cycle decay
   had taken it to 29.9997, and run 1 logged `medium -> low`, "score
   decayed", `threat_score` 30.0, with no timestamp. Fix: hysteresis, so a
   level drops only 10% below its threshold (27 / 63), and decay events
   carry `wall`. Run 2 shows no demotion. Test
   `test_score_on_a_threshold_does_not_flap`.
2. **GeoIP provenance named only the ASN database**, so city and country
   were credited to it. It now names both (see `started` above).

Details: ADR-0017, "Lab findings".
