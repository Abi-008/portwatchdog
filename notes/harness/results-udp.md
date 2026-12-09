# UDP scan detection (ADR-0024): lab run

- Date: 2026-12-10T00:46:05+05:30
- Head commit: 9169bc9 (PR 17 branch claude/project-thread-z158gg)
- Sensor: pwdog.service (make install-service), alert_only, ens160 native XDP + TCX egress
- Ran: from Kali, `harness.py run --suite udp,hping --only udp,hp_udp,udp_T1..T5,udp_top,udp_under,udp_services,udp_dns_burst,udp_mdns,udp_broadcast --target 10.10.10.10`; on pwdog-dev, `harness.py local --udp-peer 10.10.10.20`; scored with `make score-service`.

| suite | scenario | source | expected | sensor raised | first alert | result |
|---|---|---|---|---|---|---|
| evasion | udp | 10.10.10.100 | udp_scan | udp_scan | 0.6 s | PASS |
| hping | hp_udp | 10.10.10.101 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_T1 | 10.10.10.102 | udp_slow_scan | udp_slow_scan | 135.2 s | PASS |
| udp | udp_T2 | 10.10.10.103 | udp_scan | udp_scan | 4.5 s | PASS |
| udp | udp_T3 | 10.10.10.104 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_T4 | 10.10.10.105 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_T5 | 10.10.10.106 | udp_scan | udp_scan | 0.3 s | PASS |
| udp | udp_top | 10.10.10.107 | dns_version_probe, udp_scan | dns_version_probe, udp_scan | 0.2 s | PASS |
| udp | udp_under | 10.10.10.108 | none | none |  | PASS |
| udp | udp_services | 10.10.10.20 | none | none |  | PASS |
| udp | udp_dns_burst | 10.10.10.20 | none | none |  | PASS |
| udp | udp_mdns | 10.10.10.20 | none | none |  | PASS |
| udp | udp_broadcast | 10.10.10.20 | none | none |  | PASS |
| udp | local_udp_replies | 10.10.10.20 | none | none |  | PASS |
| benign | local_web | * | none | none |  | PASS |

15/15 scenarios passed (0 INFO not scored)
detection: 8/8 attack scenarios raised exactly what they should
false positives: 0/6 benign scenarios alerted (0 alerts)
time to first alert: median 0.3 s, max 135.2 s
stray alerts (from addresses no scenario used): 0
