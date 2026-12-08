# Harness results: Phase 4 application-layer detection

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP), sensor in `alert_only` mode with the
default config (`dns_ports` [53, 8053], `http_ports` include 8080). On the
target: `scripts/dns_listener.py` on 10.10.10.10:8053 (TCP+UDP, no sudo) and
`python3 -m http.server 8080`. 19 scenarios: Phase 3 first, then Phase 2,
then Phase 4, then the benign client. Manifest: `run.json`. Scored with
`make score`; the harness was driven from pwdog-dev over SSH.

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

## Sample alerts (Phase 4 types)

| type | key fields from the alert |
|---|---|
| `dns_zone_transfer` | `query` "lab.local AXFR", port 8053, reason "AXFR zone transfer request for lab.local" |
| `dns_any_query` | `query` "lab.local ANY", reason "ANY query for lab.local (deprecated, RFC 8482)" |
| `dns_version_probe` | `query` "version.bind TXT", reason "CHAOS query for version.bind: server fingerprinting" |
| `http_path_sweep` | dirb: `distinct` 40 at 0.07 s, `samples` /SiteServer /Sources /Statistics /Stats /W3SVC, `user_agent` "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)" |
| `http_recon_path` | `distinct` 3 in 0.95 s, `samples` /cgi-bin/ /console /phpMyAdmin |
| `http_scanner_ua` | `user_agent` "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", reason "User-Agent names a scanning tool: Nmap" |
| `http_spoof_header` | `header` "x-forwarded-for: 127.0.0.1", reason "x-forwarded-for claims the request comes from this host" |

## Observations

- **DNS**: each of AXFR, ANY and `version.bind` raised exactly one alert
  from one query. AXFR and ANY went over TCP, so they were read from the
  first payload segment after the handshake.
- **dirb then Nikto**: `http_path_sweep` doubled 40, 80, 160, 320, 640
  (dirb, browser-like MSIE 6 User-Agent), then 1280 and 2560 (Nikto,
  Chrome User-Agent). `http_recon_path` doubled 3 to 384. Neither tool's
  User-Agent gave it away; what it asked for did, within a second.
- **Phase 2 and 3 unchanged**: `slow_scan` after 8 ports in 105 s,
  `mean_gap` 15.01 s, `gap_cv` 0.0; `tiny_fragment` at 1 to 64 datagrams and
  `syn_scan` with `via_fragments` at 10 to 80 ports; `fragment_overlap` at
  1 and 2 datagrams.
- **benign**: 20 completed connections, no alert. The sensor saw 9981
  completed handshakes in the whole run (dirb and Nikto are real HTTP
  clients); stop line: 7663 flows, no evictions of any kind.

## Lab finding fixed on the way to 19/19

Run 1 had 18 scenarios and scored 17/18: `nikto` did not raise
`http_scanner_ua`. A capture showed Nikto 2.6.1 sends a Chrome User-Agent
on 6437 of 6560 requests and a Shellshock payload on the other 121; "Nikto"
appears only in 37 query strings. The expectation was out of date, not the
detector. `nikto` now expects the two behavioural findings, and a new `nse`
scenario (`nmap --script http-title`) keeps the User-Agent rule tested.
Details: ADR-0015, "Lab findings".
