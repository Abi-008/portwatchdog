# ADR-0023 network lockdown: verification on pwdog-dev (2026-12-09)

Commit under test: 312fe48 ("Lock the sensor service out of the network (ADR-0023)").
Abi ran `make install-service` and `make check-sandbox` (sudo) beforehand; the
check-sandbox output is not reproduced here, we rely on his report of it. Everything
below ran as the unprivileged `abi` user, no sudo.

## Sandbox evidence

    $ systemctl show pwdog.service -p ActiveState -p RestrictAddressFamilies -p IPAddressDeny -p PrivateNetwork
    IPAddressDeny=0.0.0.0/0 ::/0
    PrivateNetwork=no
    RestrictAddressFamilies=AF_NETLINK AF_UNIX
    ActiveState=active

    $ sg pwdog -c 'pwdog status'          # abi's session predates the group add
    network sandbox: IP sockets refused (no egress possible)

    $ journalctl -u pwdog -o cat --since -1h | grep '"event":"started"' | tail -1
    {"event":"started","iface":"ens160","xdp_mode":"native","mode":"alert_only",
     "local":["10.10.10.10","fe80::5f4:6c28:503d:95d9"],"profiles":47, ...
     "capabilities_dropped":true,"ip_sockets_refused":true,"existing_connections":0,"uid":997}

    $ grep Cap /proc/$(systemctl show -p MainPID --value pwdog)/status
    CapInh: 0000000000000000
    CapPrm: 0000000000000000
    CapEff: 0000000000000000
    CapBnd: 000000c000001000      # bounding set only (NET_ADMIN, PERFMON, BPF); nothing held
    CapAmb: 0000000000000000

    $ systemd-analyze security pwdog.service | tail -1
    → Overall exposure level for pwdog.service: 1.3 OK      (was 1.8 before ADR-0023)

`local` is filled (10.10.10.10 + link-local v6) even with IP sockets refused, so
local-address discovery over AF_NETLINK still works.

## Core regression (19 scenarios) against the service

Harness copied from this branch to Kali (`~/pwdog-harness/`), run over SSH:
`sudo -n python3 harness.py run --target 10.10.10.10 --out run-adr0023.json`
(manifest: `notes/harness/run-adr0023.json`), lab servers on :8080 and :8053,
service freshly restarted. Scored with `make score-service` (no local.json).

| suite | scenario | source | expected | sensor raised | first alert | result |
|---|---|---|---|---|---|---|
| core | slow | 10.10.10.20 | slow_scan | slow_scan | 135.8 s | PASS |
| core | frag | 10.10.10.20 | syn_scan, tiny_fragment | syn_scan, tiny_fragment | 0.7 s | PASS |
| core | overlap | 10.10.10.20 | fragment_overlap | fragment_overlap | 0.1 s | PASS |
| core | syn | 10.10.10.20 | syn_scan | syn_scan | 0.7 s | PASS |
| core | fin | 10.10.10.20 | fin_scan | fin_scan | 0.7 s | PASS |
| core | null | 10.10.10.20 | null_scan | null_scan | 0.7 s | PASS |
| core | xmas | 10.10.10.20 | xmas_scan | xmas_scan | 0.6 s | PASS |
| core | ack | 10.10.10.20 | ack_scan | ack_scan | 0.7 s | PASS |
| core | maimon | 10.10.10.20 | maimon_scan | maimon_scan | 0.7 s | PASS |
| core | connect | 10.10.10.20 | syn_scan | syn_scan | 0.9 s | PASS |
| core | invalid | 10.10.10.20 | invalid_flags | invalid_flags | 0.1 s | PASS |
| core | dns_axfr | 10.10.10.20 | dns_zone_transfer | dns_zone_transfer | 0.2 s | PASS |
| core | dns_any | 10.10.10.20 | dns_any_query | dns_any_query | 0.0 s | PASS |
| core | dns_version | 10.10.10.20 | dns_version_probe | dns_version_probe | 0.0 s | PASS |
| core | dirb | 10.10.10.20 | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | 0.2 s | PASS |
| core | nikto | 10.10.10.20 | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | 0.9 s | PASS |
| core | nse | 10.10.10.20 | http_scanner_ua | http_scanner_ua | 0.6 s | PASS |
| core | spoof | 10.10.10.20 | http_spoof_header | http_spoof_header | 0.0 s | PASS |
| core | benign | 10.10.10.20 | none | none |  | PASS |

19/19 scenarios passed (0 INFO not scored)
detection: 18/18 attack scenarios raised exactly what they should
time to first alert: median 0.6 s, max 135.8 s
stray alerts (from addresses no scenario used): 0

Service after the run: active, NRestarts=0, log errors 0, control refusals 0,
57 alerts, enforcement would_block 1 (alert_only mode), stray alerts 0,
false positives 0 (benign scenario raised nothing).

## Kernel counters fresh in `pwdog status` (4312fc6)

Service reinstalled by Abi (`make install-service`) from claude/project-thread-4oc7q4 at
4312fc6 (installed sensor.py contains STATS_POLL). Two status runs 14 s apart, with
`sudo nmap -sS -p 1-200 10.10.10.10` from Kali in between:

    $ sg pwdog -c "pwdog status"   # run 1
    PortWatchdog 0.1.0  up 28s  mode alert_only
    interface ens160 (native XDP)  local 10.10.10.10, fe80::5f4:6c28:503d:95d9
    packets 0  flows 0  alerts 0  profiles 47 (2 high risk)
    geoip DBIP-City-Lite 2026-12-01 + DBIP-ASN-Lite (compat=GeoLite2-ASN) 2026-12-01  log errors 0  control refusals 0
    network sandbox: IP sockets refused (no egress possible)
    enforcement: 0 active blocks  blocks 0  would_block 0  refused 0  unblocks 0  protected 4
    kernel counters (2s ago): packets 0, tcp_events 0, ringbuf_full 0, block_drops 0, malformed 0, fragments 0, non_tcp 0, verified 0, local 5, ipv6_ext 0, payloads 0

    $ sg pwdog -c "pwdog status"   # run 2, after nmap -sS -p 1-200 from Kali + 12 s
    PortWatchdog 0.1.0  up 42s  mode alert_only
    interface ens160 (native XDP)  local 10.10.10.10, fe80::5f4:6c28:503d:95d9
    packets 224  flows 201  alerts 5  profiles 47 (2 high risk)
    geoip DBIP-City-Lite 2026-12-01 + DBIP-ASN-Lite (compat=GeoLite2-ASN) 2026-12-01  log errors 0  control refusals 0
    network sandbox: IP sockets refused (no egress possible)
    enforcement: 0 active blocks  blocks 0  would_block 1  refused 0  unblocks 0  protected 4
    alert types: syn_scan 5
    kernel counters (5s ago): packets 225, tcp_events 224, ringbuf_full 0, block_drops 0, malformed 0, fragments 0, non_tcp 0, verified 0, local 7, ipv6_ext 0, payloads 0

    $ journalctl -u pwdog --since -5min -o cat | grep -c loader_stats
    0

Result: the counters line is fresh (2 s and 5 s old, both <= 6 s); kernel packets (225) >=
main packets (224) and rose from 0 to 225 between runs; the sandbox line still reads
"IP sockets refused"; no loader_stats journal spam. The scan raised syn_scan (5 alerts).
