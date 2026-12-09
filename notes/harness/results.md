# Harness results: Phase 9 enforcement gate

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP). The 19-scenario run used the default
config (`mode` `alert_only`, `make run-log`, fresh `logs/`), with the same
lab services as Phase 4-8. Manifest: `run.json`. Scored with `make score`;
the harness was driven from pwdog-dev over SSH. The enforce checks then ran
with `"mode": "enforce"` and `enforcement.base_ttl` 60; `config.json` was
restored to the committed version afterwards. Loader and BPF unchanged.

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

## alert_only run

| check | result |
|---|---|
| `started` record | `"protected": ["10.10.10.10", "127.0.0.53", "192.168.174.2", "fe80::5f4:6c28:503d:95d9"]`: this host's addresses, the systemd-resolved stub, and the NAT gateway on ens33 (192.168.174.2), which is also the upstream DNS server |
| `would_block` | Exactly one, for 10.10.10.20: ttl 600, rule `verified_high_risk`, offence 1, threat score 100, reputation high, identity verified (the DNS AXFR over TCP was the first handshake), 38 alerts (slow_scan 1, tiny_fragment 7, syn_scan 6, fragment_overlap 2, fin/null/xmas/ack/maimon 4 each, invalid_flags 1, dns_zone_transfer 1), last five alerts as evidence. Also in `blocked_ips.log` with its hash |
| Nothing dropped | `ctl blocks`: "no active blocks"; `block_drops` 0; enforcement counters blocks 0, would_block 1 |

## Enforce checks

Blocking 10.10.10.20 drops *every* packet from it, including replies to
connections pwdog-dev opens. So my SSH control session to Kali stalls while
Kali is blocked. The Kali side of each check below therefore ran as a
detached, timestamped script started before the block. Both VMs' clocks
agree.

| check | result |
|---|---|
| (a) high but unverified | `hping3 -S -F` + `nmap -sX`: 10.10.10.20 high, score 100, 7 alerts, **unverified** → no block, `ctl blocks` empty |
| (a′) unverified → verified | Kali's `curl :8080` right after (a) completed a handshake. The gate re-checked on verification and blocked at once: 60 s, offence 1, 41 drops, then `loader_expired` |
| (b) handshake, then scans | Fresh sensor and `logs/`. curl 200, then the scans: `block` 60 s, offence 1, evidence (score 90, verified_at, invalid_flags 1 + xmas_scan 1) in `blocked_ips.log` and `logs.db` |
| (c) while blocked | Kali: curl → timeout (000), ping → 0 of 3 received. `block_drops` 0 → 79. pwdog-dev at the same moment: `https://github.com` 200 and `resolvectl query example.org` answered via ens33 |
| (d) unblock | `ctl unblock 10.10.10.20` → "unblocked 10.10.10.20"; `ctl blocks` empty; Kali curl 200, ping 2 of 2 |
| (e) re-offend + expiry | New scans → `block` ttl **120**, offence 2. Kali curl still fails at +3 s and +67 s. `loader_expired` (209 drops) at 120 s, then Kali curl 200, ping 2 of 2, without operator action |
| (f) manual | `ctl block` 10.10.10.1 → "is allowlisted: never blocked"; 192.168.174.2 (gateway) and 10.10.10.10 → "is protected (this host, default gateway or DNS server)"; 127.0.0.1 loopback, 224.0.0.1 multicast, 255.255.255.255 broadcast all refused; `--ttl 0` → "bad ttl". Each refusal logged as `block_refused` with the uid and pid. `block 10.10.10.20 --ttl 30` → blocked (Kali curl 000); `unblock --all` → "unblocked 1: 10.10.10.20", Kali curl 200 |
| (g) spoofed sources | `hping3 -a` 10.10.10.1, 192.168.174.2 and the unprotected 10.10.10.77, each sending S+F, Xmas and NULL floods (3 × 1000 packets): every one ended high, score 100, 24 alerts, **unverified**, and was **never blocked** (`blocks` counter unchanged at 4) |
| (h) stop lifts blocks | Auto block with 59 s left; SIGINT to the sensor: `stopped`, XDP detached, socket removed. Kali curl 200 and ping 2 of 2 within 4 s, long before the TTL |
| (i) notifier | `dbus-monitor`: "Blocked 10.10.10.20 for 1 min" / "blocked automatically · threat score 100 · undo: pwdog.ctl unblock", urgency 2 (critical), right after "Impossible TCP flags from 10.10.10.20" |

## Security finding (fixed in d3ab524, re-tested below)

**A spoofed scan plus any later legitimate connection gets the real host
blocked.** "Verified" is a property of the *address*: once that address
completes one handshake, it is set on the profile, and the gate then
trusts *all* the alerts already counted against it. Those alerts can have
come from forged packets: pre-handshake probes, and also the app-layer
payloads, which XDP reports without requiring a handshake.

Check (a′) shows the sequence. The source became high risk on invalid_flags
and xmas_scan alone, both spoofable. A single normal `curl` then got it
blocked, with evidence containing no handshake-bound alert. So an attacker
who forges scans as a real client X (a colleague's workstation, a
monitoring host) gets X blocked the next time X uses the service. That is
v1's self-DoS (ADR-0001) moved from "anyone" to "any host that talks to
us". The gateway and DNS server stay safe because they are protected
outright.

Suggested direction: gate on *verified evidence*, not a verified address.
Count toward the block score only alerts raised on flows that completed
a handshake (a flag the flow table already has: `mark_verified`), or
whose source was verified before the alert *and* the alert is
handshake-bound (connect scan, HTTP/DNS-over-TCP on established flows).
This needs an ADR-0020 amendment, so I left the code unchanged.

## Lab finding fixed

**`ctl status` hid enforcement.** The status reply had `blocks_active` and
the gate's counters, but the text output printed none of them. It now
prints one line: `enforcement: N active blocks  blocks …  would_block …
refused …  unblocks …  protected …`, plus "PAUSED (ctl resume)" when the
circuit breaker has tripped. Test: `test_status_text_shows_enforcement`.

## Observations (not changed)

- Manual blocks count as offences. After the manual tests, Kali's next
  automatic block would start at offence 5 (960 s). Arguably an operator's
  test block should not escalate the automatic TTL.
- A block cuts the defender's own outbound connections to the blocked host
  too (replies are dropped). This is expected for a source block, but worth
  one line in SETUP.md.

## Re-run after the connection-score fix (d3ab524 + 06de92d)

The gate now blocks on a **connection score**. It counts only app-layer
alerts (DNS/HTTP recon) whose payloads arrived on kernel-verified TCP flows.
Port scans still alert but never auto-block (ADR-0020 amendment).

I fast-forwarded to d3ab524 and ran \`make install\`, \`make test\` (368
passed, 28 skipped) and \`make lint\` (clean). \`make test-bpf\` needs sudo,
so I didn't run it (the loader and BPF are unchanged). The lab ran with
\`"mode": "enforce"\`, \`base_ttl\` 60, a fresh \`logs/\`, and \`http.server 8080\`.

| check | result |
|---|---|
| (a) forged evidence + one real curl | Kali sent \`hping3 -S -F\` + \`nmap -sX\`, then 6 handshake-less \`hping3 -A -P\` segments to 8080 carrying \`GET /.git/config\`, \`User-Agent: Nikto\` and \`X-Forwarded-For: 127.0.0.1\` (raised \`http_scanner_ua\` and \`http_spoof_header\`). Threat score 100, unverified. Then \`curl :8080\` (200), which verified the address. **No block**: \`ctl blocks\` empty; profile \`connection_score\` 0.0, \`bound_counts\` {}. PASS |
| (b) nikto over real connections | \`nikto -h http://10.10.10.10:8080\`: blocked about 2 s after start. \`block\` rule \`verified_high_risk\`, ttl 60, offence 1, threat_score 100, **connection_score 100**, \`connection_evidence\` {http_path_sweep 2, http_recon_path 1}. During the block Kali's curl timed out (000) and its ping got 0 of 3; \`block_drops\` 53. \`ctl unblock 10.10.10.20\` gave curl 200, and Kali stayed unblocked. PASS (after the fix below) |
| (c) port scans in enforce | \`nmap -sS -p1-1000\` + \`nmap -sX -p1-1000\` from Kali, which is verified with connection_score still 99.9: 7 syn_scan + 7 xmas_scan alerts, **no block**, curl 200. PASS |
| (d) alert_only harness | Committed config, \`make run-log\`, full Kali harness: **19/19** (table at the top is this run). Exactly one \`would_block\` for 10.10.10.20: ttl 600, threat_score 100, connection_score 100, connection_evidence {dns_zone_transfer 1, dns_any_query 1, http_path_sweep 1}, 41 alerts. 0 blocks. PASS |

### Lab finding fixed (06de92d): an unblock was undone at once by old evidence

On d3ab524, 0.7 s after \`ctl unblock 10.10.10.20\`, a late request from the
still-running nikto raised an alert. The gate re-checked the profile and
re-blocked the source with a **doubled TTL (offence 2, 120 s) and the same
connection evidence** as the first block. The gate re-runs on every alert,
including forgeable port-scan alerts, and the connection score decays with
a 24 h half-life. That meant:

- an operator's unblock was undone by the next stray alert;
- after a block expired, forged scans "from" the source re-blocked the real
  host, and escalated its TTL, on evidence it had already been blocked for.
  This is the original finding again, one step later.

Fix: an automatic block needs connection-bound evidence **newer than the
source's last block or unblock**. Tests:
\`test_unblock_is_not_undone_by_old_evidence\` and
\`test_forged_scans_after_expiry_do_not_reblock_on_served_evidence\`.
Check (c) above is the lab proof: 14 scan alerts against a verified source
whose connection score was still 99.9, and no block. Tests after the fix:
370 passed, 28 skipped; lint clean.

### Still open (not changed)

- Manual blocks still count as offences, so they escalate the next
  automatic TTL.
- \`block\` records emitted from the bound-evidence and handshake paths have
  no \`wall\` on the sensor's stdout. \`logs.db\` and \`blocked_ips.log\` add one.
- \`loader_stats\` in \`status\` is empty until the loader's first periodic
  stats line, so \`block_drops\` reads as missing for the first seconds.
