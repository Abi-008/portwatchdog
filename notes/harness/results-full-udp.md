# Full Phase 11 regression with UDP detection (ADR-0024)

- Date: 2026-12-10T01:08:52+05:30
- Head commit: 9169bc9 (PR 17 branch claude/project-thread-z158gg)
- Sensor: pwdog.service, alert_only, ens160 native XDP + TCX egress
- Ran: from Kali, `harness.py run --suite all --target 10.10.10.10`; on pwdog-dev, `harness.py local --udp-peer 10.10.10.20`; scored with `make score-service`.

| suite | scenario | source | expected | sensor raised | first alert | result |
|---|---|---|---|---|---|---|
| benign | browse | 10.10.10.20 | none | none |  | PASS |
| benign | visit35 | 10.10.10.20 | none | none |  | PASS |
| benign | health | 10.10.10.20 | none | none |  | PASS |
| benign | ports | 10.10.10.20 | none | none |  | PASS |
| benign | dns | 10.10.10.20 | none | none |  | PASS |
| benign | retry | 10.10.10.20 | none | none |  | PASS |
| matrix | syn_T1 | 10.10.10.100 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | fin_T1 | 10.10.10.101 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | null_T1 | 10.10.10.102 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | xmas_T1 | 10.10.10.103 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | ack_T1 | 10.10.10.104 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | maimon_T1 | 10.10.10.105 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | syn_T2 | 10.10.10.106 | syn_scan | syn_scan | 4.5 s | PASS |
| matrix | fin_T2 | 10.10.10.107 | fin_scan | fin_scan | 4.5 s | PASS |
| matrix | null_T2 | 10.10.10.108 | null_scan | null_scan | 4.5 s | PASS |
| matrix | xmas_T2 | 10.10.10.109 | xmas_scan | xmas_scan | 4.5 s | PASS |
| matrix | ack_T2 | 10.10.10.110 | ack_scan | ack_scan | 4.5 s | PASS |
| matrix | maimon_T2 | 10.10.10.111 | maimon_scan | maimon_scan | 4.5 s | PASS |
| matrix | syn_T3 | 10.10.10.112 | syn_scan | syn_scan | 0.1 s | PASS |
| matrix | fin_T3 | 10.10.10.113 | fin_scan | fin_scan | 0.1 s | PASS |
| matrix | null_T3 | 10.10.10.114 | null_scan | null_scan | 0.1 s | PASS |
| matrix | xmas_T3 | 10.10.10.115 | xmas_scan | xmas_scan | 0.1 s | PASS |
| matrix | ack_T3 | 10.10.10.116 | ack_scan | ack_scan | 0.1 s | PASS |
| matrix | maimon_T3 | 10.10.10.117 | maimon_scan | maimon_scan | 0.1 s | PASS |
| matrix | syn_T4 | 10.10.10.118 | syn_scan | syn_scan | 0.1 s | PASS |
| matrix | fin_T4 | 10.10.10.119 | fin_scan | fin_scan | 0.1 s | PASS |
| matrix | null_T4 | 10.10.10.120 | null_scan | null_scan | 0.1 s | PASS |
| matrix | xmas_T4 | 10.10.10.121 | xmas_scan | xmas_scan | 0.1 s | PASS |
| matrix | ack_T4 | 10.10.10.122 | ack_scan | ack_scan | 0.1 s | PASS |
| matrix | maimon_T4 | 10.10.10.123 | maimon_scan | maimon_scan | 0.1 s | PASS |
| matrix | syn_T5 | 10.10.10.124 | syn_scan | syn_scan | 0.1 s | PASS |
| matrix | fin_T5 | 10.10.10.125 | fin_scan | fin_scan | 0.1 s | PASS |
| matrix | null_T5 | 10.10.10.126 | null_scan | null_scan | 0.1 s | PASS |
| matrix | xmas_T5 | 10.10.10.127 | xmas_scan | xmas_scan | 0.1 s | PASS |
| matrix | ack_T5 | 10.10.10.128 | ack_scan | ack_scan | 0.1 s | PASS |
| matrix | maimon_T5 | 10.10.10.129 | maimon_scan | maimon_scan | 0.1 s | PASS |
| evasion | delay7 | 10.10.10.130 | slow_scan | slow_scan | 77.1 s | PASS |
| evasion | delay5 | 10.10.10.131 | syn_scan | syn_scan | 55.1 s | PASS |
| evasion | decoys | 10.10.10.132 +3 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | mtu16 | 10.10.10.136 | syn_scan, tiny_fragment | syn_scan, tiny_fragment | 0.1 s | PASS |
| evasion | padded | 10.10.10.137 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | srcport53 | 10.10.10.138 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | badsum | 10.10.10.139 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | under | 10.10.10.140 | none | none |  | PASS |
| evasion | udp | 10.10.10.141 | udp_scan | udp_scan | 0.2 s | PASS |
| evasion | sctp | 10.10.10.142 | none | none |  | INFO |
| evasion | ipproto | 10.10.10.143 | none | none |  | INFO |
| hping | hp_syn | 10.10.10.144 | syn_scan | syn_scan | 0.2 s | PASS |
| hping | hp_fin | 10.10.10.145 | fin_scan | fin_scan | 0.2 s | PASS |
| hping | hp_null | 10.10.10.146 | null_scan | null_scan | 0.2 s | PASS |
| hping | hp_xmas | 10.10.10.147 | xmas_scan | xmas_scan | 0.2 s | PASS |
| hping | hp_ecn | 10.10.10.148 | syn_scan | syn_scan | 0.2 s | PASS |
| hping | hp_synfin | 10.10.10.149 | invalid_flags | invalid_flags | 0.0 s | PASS |
| hping | hp_repeat | 10.10.10.150 | none | none |  | PASS |
| hping | hp_icmp | 10.10.10.151 | none | none |  | INFO |
| hping | hp_udp | 10.10.10.152 | udp_scan | udp_scan | 0.2 s | PASS |
| core | slow | 10.10.10.20 | slow_scan | slow_scan | 75.7 s | PASS |
| core | frag | 10.10.10.20 | syn_scan, tiny_fragment | syn_scan, tiny_fragment | 0.6 s | PASS |
| core | overlap | 10.10.10.20 | fragment_overlap | fragment_overlap | 0.0 s | PASS |
| core | syn | 10.10.10.20 | syn_scan | syn_scan | 0.6 s | PASS |
| core | fin | 10.10.10.20 | fin_scan | fin_scan | 0.6 s | PASS |
| core | null | 10.10.10.20 | null_scan | null_scan | 0.6 s | PASS |
| core | xmas | 10.10.10.20 | xmas_scan | xmas_scan | 0.6 s | PASS |
| core | ack | 10.10.10.20 | ack_scan | ack_scan | 0.6 s | PASS |
| core | maimon | 10.10.10.20 | maimon_scan | maimon_scan | 0.6 s | PASS |
| core | connect | 10.10.10.20 | syn_scan | syn_scan | 0.6 s | PASS |
| core | invalid | 10.10.10.20 | invalid_flags | invalid_flags | 0.0 s | PASS |
| core | dns_axfr | 10.10.10.20 | dns_zone_transfer | dns_zone_transfer | 0.1 s | PASS |
| core | dns_any | 10.10.10.20 | dns_any_query | dns_any_query | 0.0 s | PASS |
| core | dns_version | 10.10.10.20 | dns_version_probe | dns_version_probe | 0.0 s | PASS |
| core | dirb | 10.10.10.20 | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | 0.1 s | PASS |
| core | nikto | 10.10.10.20 | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | 1.9 s | PASS |
| core | nse | 10.10.10.20 | http_scanner_ua | http_scanner_ua | 0.6 s | PASS |
| core | spoof | 10.10.10.20 | http_spoof_header | http_spoof_header | 0.0 s | PASS |
| core | benign | 10.10.10.20 | none | none |  | PASS |
| udp | udp_T1 | 10.10.10.153 | udp_slow_scan | udp_slow_scan | 135.2 s | PASS |
| udp | udp_T2 | 10.10.10.154 | udp_scan | udp_scan | 4.5 s | PASS |
| udp | udp_T3 | 10.10.10.155 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_T4 | 10.10.10.156 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_T5 | 10.10.10.157 | udp_scan | udp_scan | 0.2 s | PASS |
| udp | udp_top | 10.10.10.158 | dns_version_probe, udp_scan | dns_version_probe, udp_scan | 0.2 s | PASS |
| udp | udp_under | 10.10.10.159 | none | none |  | PASS |
| udp | udp_services | 10.10.10.20 | none | none |  | PASS |
| udp | udp_dns_burst | 10.10.10.20 | none | none |  | PASS |
| udp | udp_mdns | 10.10.10.20 | none | none |  | PASS |
| udp | udp_broadcast | 10.10.10.20 | none | none |  | PASS |
| udp | local_udp_replies | 10.10.10.20 | none | none |  | PASS |
| benign | local_web | * | none | none |  | PASS |

85/85 scenarios passed (3 INFO not scored)
detection: 69/69 attack scenarios raised exactly what they should
false positives: 0/12 benign scenarios alerted (0 alerts)
time to first alert: median 0.2 s, max 135.2 s
stray alerts (from addresses no scenario used): 0
