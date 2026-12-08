# Harness results: Phase 2 signature detection

Run 2026-12-08 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP), sensor in `alert_only` mode with default
thresholds (10 ports / 60 s). Manifest: `run.json`. Scored with `make score`.

| scenario | expected | sensor raised | result |
|---|---|---|---|
| syn | syn_scan | syn_scan | PASS |
| fin | fin_scan | fin_scan | PASS |
| null | null_scan | null_scan | PASS |
| xmas | xmas_scan | xmas_scan | PASS |
| ack | ack_scan | ack_scan | PASS |
| maimon | maimon_scan | maimon_scan | PASS |
| connect | syn_scan | syn_scan | PASS |
| invalid | invalid_flags | invalid_flags | PASS |
| benign | none | none | PASS |

9/9 scenarios passed.

Observations:
- Each 100-port scan produced 4 alerts (at 10, 20, 40, 80 distinct ports)
  instead of 100; the first came within a few milliseconds of the scan starting.
- The connect scan (`-sT`, 300 ports) re-alerted at 160 and 320 distinct
  ports, continuing the same source's SYN evidence (ADR-0012 doubling rule).
- One SYN+FIN packet was enough for `invalid_flags`.
- Benign: 20 complete connections to :8080 produced kernel-verified
  handshakes and zero alerts.
- Probe TTLs from one host ranged 37–59: nmap randomises TTL on crafted
  packets; a real stack's TTL from one LAN host would be constant.

Not covered yet (known misses, later phases): slow scans (`-T0/-T1`),
fragmented scans (`-f`), decoys (`-D`), distributed scans, UDP.
