# Phase 11 test matrix: cloud dry run (network namespaces)

Run 2026-12-09 in the cloud container: sensor in netns pwt-sensor (veth vs0, native XDP, lab config with interface vs0), attacker netns pwt-attacker with real nmap 7.94 (no hping3 there, so the hping suite runs only in the lab). Suites benign, matrix, evasion; spoofed cells from 10.199.0.100+ as /32 aliases. Command: `ip netns exec pwt-attacker python3 scripts/harness.py run --target 10.199.0.10 --suite benign,matrix,evasion --lab-net 10.199.0.0/24 --pool 10.199.0.100-10.199.0.199`.

| suite | scenario | source | expected | sensor raised | first alert | result |
|---|---|---|---|---|---|---|
| benign | browse | 10.199.0.20 | none | none |  | PASS |
| benign | visit35 | 10.199.0.20 | none | none |  | PASS |
| benign | health | 10.199.0.20 | none | none |  | PASS |
| benign | ports | 10.199.0.20 | none | none |  | PASS |
| benign | dns | 10.199.0.20 | none | none |  | PASS |
| benign | retry | 10.199.0.20 | none | none |  | PASS |
| matrix | syn_T1 | 10.199.0.100 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | fin_T1 | 10.199.0.101 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | null_T1 | 10.199.0.102 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | xmas_T1 | 10.199.0.103 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | ack_T1 | 10.199.0.104 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | maimon_T1 | 10.199.0.105 | slow_scan | slow_scan | 135.2 s | PASS |
| matrix | syn_T2 | 10.199.0.106 | syn_scan | syn_scan | 4.5 s | PASS |
| matrix | fin_T2 | 10.199.0.107 | fin_scan | fin_scan | 4.5 s | PASS |
| matrix | null_T2 | 10.199.0.108 | null_scan | null_scan | 4.5 s | PASS |
| matrix | xmas_T2 | 10.199.0.109 | xmas_scan | xmas_scan | 4.5 s | PASS |
| matrix | ack_T2 | 10.199.0.110 | ack_scan | ack_scan | 4.5 s | PASS |
| matrix | maimon_T2 | 10.199.0.111 | maimon_scan | maimon_scan | 4.5 s | PASS |
| matrix | syn_T3 | 10.199.0.112 | syn_scan | syn_scan | 0.1 s | PASS |
| matrix | fin_T3 | 10.199.0.113 | fin_scan | fin_scan | 0.1 s | PASS |
| matrix | null_T3 | 10.199.0.114 | null_scan | null_scan | 0.1 s | PASS |
| matrix | xmas_T3 | 10.199.0.115 | xmas_scan | xmas_scan | 0.1 s | PASS |
| matrix | ack_T3 | 10.199.0.116 | ack_scan | ack_scan | 0.1 s | PASS |
| matrix | maimon_T3 | 10.199.0.117 | maimon_scan | maimon_scan | 0.1 s | PASS |
| matrix | syn_T4 | 10.199.0.118 | syn_scan | syn_scan | 0.1 s | PASS |
| matrix | fin_T4 | 10.199.0.119 | fin_scan | fin_scan | 0.1 s | PASS |
| matrix | null_T4 | 10.199.0.120 | null_scan | null_scan | 0.1 s | PASS |
| matrix | xmas_T4 | 10.199.0.121 | xmas_scan | xmas_scan | 0.1 s | PASS |
| matrix | ack_T4 | 10.199.0.122 | ack_scan | ack_scan | 0.1 s | PASS |
| matrix | maimon_T4 | 10.199.0.123 | maimon_scan | maimon_scan | 0.1 s | PASS |
| matrix | syn_T5 | 10.199.0.124 | syn_scan | syn_scan | 0.1 s | PASS |
| matrix | fin_T5 | 10.199.0.125 | fin_scan | fin_scan | 0.1 s | PASS |
| matrix | null_T5 | 10.199.0.126 | null_scan | null_scan | 0.1 s | PASS |
| matrix | xmas_T5 | 10.199.0.127 | xmas_scan | xmas_scan | 0.1 s | PASS |
| matrix | ack_T5 | 10.199.0.128 | ack_scan | ack_scan | 0.1 s | PASS |
| matrix | maimon_T5 | 10.199.0.129 | maimon_scan | maimon_scan | 0.1 s | PASS |
| evasion | delay7 | 10.199.0.130 | slow_scan | slow_scan | 77.1 s | PASS |
| evasion | delay5 | 10.199.0.131 | syn_scan | syn_scan | 55.1 s | PASS |
| evasion | decoys | 10.199.0.132 +3 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | mtu16 | 10.199.0.136 | syn_scan, tiny_fragment | syn_scan, tiny_fragment | 0.1 s | PASS |
| evasion | padded | 10.199.0.137 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | srcport53 | 10.199.0.138 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | badsum | 10.199.0.139 | syn_scan | syn_scan | 0.1 s | PASS |
| evasion | under | 10.199.0.140 | none | none |  | PASS |
| evasion | udp | 10.199.0.141 | none | none |  | INFO |
| evasion | sctp | 10.199.0.142 | none | none |  | INFO |
| evasion | ipproto | 10.199.0.143 | none | none |  | INFO |

44/44 scenarios passed (3 INFO not scored)
detection: 37/37 attack scenarios raised exactly what they should
false positives: 0/6 benign scenarios alerted (0 alerts)
time to first alert: median 0.1 s, max 135.2 s
stray alerts (from addresses no scenario used): 0
