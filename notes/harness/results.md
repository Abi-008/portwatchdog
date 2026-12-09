# Harness results: Phase 11 test matrix (lab)

**When and where.** 2026-12-09, 15:28-15:46 IST. pwdog-attacker (Kali,
10.10.10.20) against pwdog-dev (10.10.10.10, `ens160`, vmxnet3, native XDP).
Run as `sudo python3 harness.py run --target 10.10.10.10 --suite all` over
SSH, about 18 minutes. Spoofed cells came from the pool 10.10.10.100-199,
each address added as a /32 alias on Kali's `eth1` only for its scan.

**Before the run.**
- I ping-swept the pool from Kali: no host answered. Kali's ARP entries for
  the pool were all INCOMPLETE, and pwdog-dev had none.
- The lab segment uses static addresses: Kali's `pwdog-lab` connection is
  `ipv4.method manual`.
- After the run, Kali's `eth1` had only 10.10.10.20/24: every alias was
  removed.

**Sensor.** The systemd service (`pwdog.service`, user pwdog), `alert_only`.
It had run continuously since 14:07, so the process was still the **Phase
10 code as first installed (9d72df6)**. Abi's re-run of `make
install-service` after PR 11 updated `/opt/pwdog` at 14:59 but didn't
restart the unit (finding 1). So the restart-seeding fix in this PR's
bbc2449 was not under test. Lab services: `python3 -m http.server 8080` and
`scripts/dns_listener.py` (8053). Local suite: `python3 scripts/harness.py
local --out notes/harness/local.json` on pwdog-dev during the core suite.
Scored with `make score-service` (journal plus `local.json`).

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
| matrix | null_T2 | 10.10.10.108 | null_scan | null_scan | 4.4 s | PASS |
| matrix | xmas_T2 | 10.10.10.109 | xmas_scan | xmas_scan | 4.5 s | PASS |
| matrix | ack_T2 | 10.10.10.110 | ack_scan | ack_scan | 4.4 s | PASS |
| matrix | maimon_T2 | 10.10.10.111 | maimon_scan | maimon_scan | 4.4 s | PASS |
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
| evasion | udp | 10.10.10.141 | none | none |  | INFO |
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
| hping | hp_udp | 10.10.10.152 | none | none |  | INFO |
| core | slow | 10.10.10.20 | slow_scan | slow_scan | 75.6 s | PASS |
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
| core | dns_axfr | 10.10.10.20 | dns_zone_transfer | dns_zone_transfer | 0.0 s | PASS |
| core | dns_any | 10.10.10.20 | dns_any_query | dns_any_query | 0.0 s | PASS |
| core | dns_version | 10.10.10.20 | dns_version_probe | dns_version_probe | 0.0 s | PASS |
| core | dirb | 10.10.10.20 | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | 0.1 s | PASS |
| core | nikto | 10.10.10.20 | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | 1.8 s | PASS |
| core | nse | 10.10.10.20 | http_scanner_ua | http_scanner_ua | 0.5 s | PASS |
| core | spoof | 10.10.10.20 | http_spoof_header | none |  | FAIL |
| core | benign | 10.10.10.20 | none | none |  | PASS |
| benign | local_web | * | none | none |  | PASS |

70/71 scenarios passed (5 INFO not scored)
detection: 60/61 attack scenarios raised exactly what they should
false positives: 0/7 benign scenarios alerted (0 alerts)
time to first alert: median 0.1 s, max 135.2 s
stray alerts (from addresses no scenario used): 0

## Summary

- **70/71 scored scenarios passed**; 5 INFO rows not scored.
- **Detection:** 60/61 attack scenarios raised exactly their expected
  types. The one miss is core `spoof` (finding 2).
- **False positives:** 0 of 7 benign scenarios raised anything (browse,
  visit35, health, ports, dns, retry, local_web), plus the core `benign`
  row. Stray alerts: **0**.
- **Time to first alert:**
  - Median 0.1 s.
  - T3-T5 and most evasion cells: 0.1 s. hping cells: 0.0-0.2 s.
  - T2 (polite, 0.4 s apart): 4.4-4.5 s.
  - `delay5` (5 s apart): 55.1 s. `delay7` (7 s apart, into the slow ledger): 77.1 s.
  - T1 (sneaky, 15 s apart): 135.2 s, because the slow ledger needs 8 ports.
- **Evasion:** decoys (every decoy source reported), 16-byte fragments
  (`syn_scan` + `tiny_fragment`), padding, source port 53 and bad checksums
  were all detected. `under` (one port below the threshold) and `hp_repeat`
  (same port retried) correctly raised nothing.
- **Coverage gaps (INFO, by design not detected):** UDP scan (`-sU`), SCTP
  INIT scan (`-sY`), IP-protocol scan (`-sO`), ICMP echo host discovery, and
  UDP datagrams to consecutive ports (hping). v2 sees only TCP probes, plus
  UDP payloads on watched DNS ports.
- **Sensor load** after the run, service up 1 h 42 min covering the Phase 10
  and Phase 11 runs: 22.7 s CPU in total (`CPUUsageNSec`), %CPU 0.1-0.2 while
  sampled during the matrix, RSS 35 MB, unit memory peak 49 MB. Kernel
  counters: packets 106625, tcp_events 105420, **ringbuf_full 0**,
  malformed 0, fragments 652, non_tcp 84, verified 20364, payloads 17561,
  block_drops 0. The service log had 0 log errors and 0 control refusals.

## Findings

**1. `make install-service` didn't restart a running service (fixed,
e60ad99).** It used `systemctl enable --now`, which starts a stopped unit
and does nothing to a running one. So the re-install after PR 11 changed
`/opt/pwdog` while the old code kept running. `install-service` and
`install-notifier` now `enable` and then `restart`. Test:
`test_reinstall_restarts_the_running_unit`.

**2. Reused source port hid HTTP/DNS requests from detection (the FAIL;
fixed in XDP, 4839c9b).** The `spoof` request's connection used Kali's
source port 44474. Kali's ephemeral range (32768-60999, 28k ports) had
wrapped after the ~20k connections of the Phase 10 and 11 runs. That
4-tuple had already carried two connections, the latest 26 s earlier during
nikto.

`payload_flows` counts reported data segments (at most 2) per 4-tuple and
is only aged out by its LRU. So the new connection's request never reached
userspace. In the journal, 6201 of Kali's 11314 source ports to 8080 were
used more than once. The same thing is a deliberate evasion: send two
harmless requests from one source port, then reuse it (`curl
--local-port`, a raw sender), and every later request on that port is
invisible to the HTTP and DNS-over-TCP detectors.

The fix: a SYN without ACK, which is a new connection, deletes the
4-tuple's entry before counting. A forged SYN can only cause two extra
reports for that flow. Kernel test:
`test_new_connection_on_a_reused_port_is_reported_again`. **It needs root:
not yet run.** Abi needs to run `sudo make test-bpf`, then
`make install-service`, which now restarts the service.

Harness side, unchanged: the core suite reuses Kali's own address after
about 20k benign and matrix connections, so this condition is likely on any
lab run long enough. Once the fix is installed the `spoof` row should pass
as it is.

Tests: 398 passed, 34 skipped; ruff clean. `make bpf` builds the new
program, but the verifier load was not run (no root).

## Re-run after the fixes (PR 12 merged, 16:00)

Abi merged PR 12 and ran `git pull` and `make install-service` ("done").
The kernel tests, `test_new_connection_on_a_reused_port_is_reported_again`
included, were run as root in the cloud container before the merge: all
passed (full suite, 2026-12-09). `sudo make test-bpf` on pwdog-dev was not
needed. The live checks below exercise the same code on the lab kernel.
- **Restart:** the service restarted onto the new code. ActiveEnterTimestamp
  16:00:34 is after the new loader (16:00:28) and `/opt/pwdog` (16:00:31)
  were installed. So the install-now-restarts fix works.
- **New code running:** the `started` event has `existing_connections: 0`,
  a field this PR added. It also has `capabilities_dropped: true`, uid 997.
- **CLI:** `pwdog status` answers.

| check | result |
|---|---|
| `harness.py run --only spoof,nse` from Kali (merged harness) | **2/2 PASS**: `nse` → `http_scanner_ua` (0.5 s), `spoof` → `http_spoof_header` (0.0 s); stray 0 |
| Deliberate port reuse, `curl --local-port 45556` ×3, 5 s apart, the third with `X-Real-IP: 127.0.0.1` | **PASS**: all three 200. The third connection on the same 4-tuple raised `http_spoof_header` (`x-real-ip: 127.0.0.1`). Before the fix, the first two connections used up the 4-tuple's 2-segment budget and the third was never reported |

A first attempt on port 45555 sent `X-Forwarded-For` as the third request.
That one couldn't count either way: the `spoof` scenario had just alerted
on `x-forwarded-for` from the same source, so the detector's 300 s
cooldown held it back (correct behaviour). That's why the second attempt
used a header not seen before.

The service is left active in `alert_only`.
