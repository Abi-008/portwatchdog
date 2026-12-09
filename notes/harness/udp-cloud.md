# UDP suite, cloud dry run (ADR-0024)

2026-12-09, before the lab run. Two network namespaces joined by a veth
pair on the cloud container's kernel (6.18): `pwd-s` (10.10.10.10, the
sensor with XDP + TCX egress, kernel defaults including the ICMP rate
limit) and `pwd-a` (10.10.10.20, the harness with real nmap 7.94).
`scripts/dns_listener.py` ran on both sides; `harness.py local --udp-peer
10.10.10.20` ran in the sensor namespace (its internet fetches fail there:
no route; that row only proves the UDP part).

    harness.py run --only udp,udp_T1..udp_T5,udp_top,udp_under,udp_services,udp_dns_burst,udp_mdns,udp_broadcast
    harness.py local --udp-peer 10.10.10.20

hping3 is not installed in the cloud container, so `hp_udp` runs only in the lab.

| suite | scenario | source | expected | sensor raised | first alert | result |
|---|---|---|---|---|---|---|
| evasion | udp | 10.10.10.100 | udp_scan | udp_scan | 0.3 s | PASS |
| udp | udp_T1 | 10.10.10.101 | udp_slow_scan | udp_slow_scan | 135.2 s | PASS |
| udp | udp_T2 | 10.10.10.102 | udp_scan | udp_scan | 4.5 s | PASS |
| udp | udp_T3 | 10.10.10.103 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_T4 | 10.10.10.104 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_T5 | 10.10.10.105 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_top | 10.10.10.106 | dns_version_probe, udp_scan | dns_version_probe, udp_scan | 0.2 s | PASS |
| udp | udp_under | 10.10.10.107 | none | none |  | PASS |
| udp | udp_services | 10.10.10.20 | none | none |  | PASS |
| udp | udp_dns_burst | 10.10.10.20 | none | none |  | PASS |
| udp | udp_mdns | 10.10.10.20 | none | none |  | PASS |
| udp | udp_broadcast | 10.10.10.20 | none | none |  | PASS |
| udp | local_udp_replies | 10.10.10.20 | none | none |  | PASS |
| benign | local_web | * | none | none |  | PASS |

14/14 scenarios passed (0 INFO not scored)
detection: 7/7 attack scenarios raised exactly what they should
false positives: 0/6 benign scenarios alerted (0 alerts)
time to first alert: median 0.2 s, max 135.2 s
stray alerts (from addresses no scenario used): 0

Sensor status at the end: `udp: 237 datagrams  66 port-unreachables sent`;
kernel counters `udp_events 272, udp_replies 77, unreach 66, egress_udp 271,
ringbuf_full 0`. `udp_replies` is what the kernel filtered before userspace:
the 60 answers to the sensor host's own lookups, the 10 late answers, and
the port-unreachables our kernel sent back for those late answers (the
ICMP rate limit suppressed a few, hence 77 rather than 80).
