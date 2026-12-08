# ADR-0015: XDP hands up a bounded payload prefix for watched ports; DNS and HTTP recon are judged in userspace

- Status: accepted (2026-12-09)
- Replaces in v1: application-layer detection on Scapy-captured packets (every packet copied to Python, DNS/HTTP parsed with Scapy layers)

## Context

Phase 4 needs request contents: the DNS question (QTYPE, QCLASS, name)
and the HTTP request line and headers. Until now XDP sent only header
fields. Copying every payload to userspace would turn the ring buffer into a
packet capture: a download would cost one event per segment, and an attacker
could flood the sensor with junk data to bury real events.

## Decision

- **Watched ports only.** The loader takes `--tcp-ports` / `--udp-ports`
  (from `detection.app.dns_ports` and `http_ports`, ≤16 each) and fills a
  65,536-slot `app_ports` array map before attach. Every other payload stays
  in the kernel.
- **Bounded per event.** XDP copies at most 512 bytes (a DNS query fits; an
  HTTP request line and the usual headers fit), bounded by the **IP length**,
  so Ethernet padding never counts as payload (the Phase 3 lesson).
- **Bounded per flow.** An LRU map counts data segments per TCP flow; only the
  first 2 are reported. Requests live at the start of a connection.
- **Hex across the boundary.** The loader prints payload bytes as hex;
  `ingest.py` re-checks hex, length (≤512) and protocol.
- **Strict parsers in Python** (`app_detector.py`):
  - DNS: the first question; QR must be 0; labels ≤63 bytes, printable;
    name ≤255; no compression pointers (illegal in a question). The TCP 2-byte
    length prefix is handled.
  - HTTP: `METHOD target HTTP/x.y`, then at most 32 headers; a header cut off
    by the 512-byte cap is dropped, not guessed.
- **Findings** (alert per source and type; first at threshold, then on
  doubling or after `cooldown_seconds`):
  - `dns_zone_transfer`: AXFR/IXFR (one is enough);
  - `dns_any_query`: QTYPE ANY (RFC 8482 deprecated it for resolvers);
  - `dns_version_probe`: CHAOS TXT `version.bind` and friends (fingerprinting);
  - `http_scanner_ua`: the User-Agent names a recon tool (sqlmap, Nmap NSE,
    gobuster, older Nikto, ...). A cheap, zero-false-positive signal for
    tools left on their defaults, never the only one: anyone can change a
    User-Agent, and current Nikto (>= 2.5) ships a Chrome one by default;
  - `http_recon_path`: ≥3 distinct requests (in 10 min) for files only a
    prober asks for (`/.git/`, `/.env`, `/phpmyadmin`, `../` traversal...);
  - `http_path_sweep`: ≥40 distinct non-asset paths in 60 s (directory brute
    force). Static assets (.js, .css, images, fonts) never count, because a
    browser loading one page asks for dozens;
  - `http_spoof_header`: `X-Forwarded-For` and similar claim loopback.
- Only payloads addressed to one of the interface's own addresses are judged.

## Consequences

- A tool that fakes its User-Agent (dirb does by default) is still caught by
  the paths it must ask for; the User-Agent rule is a cheap, high-precision
  extra, not the main line.
- No TCP stream reassembly: an attacker who sends two junk segments first, or
  splits the request line across many tiny segments, hides the request from
  this detector. Accepted for a recon detector; recorded as a known miss.
- HTTPS is opaque (encrypted). Only plaintext HTTP ports are watched.
- The lab DNS listener runs on 8053 (unprivileged), so the lab config watches
  `dns_ports: [53, 8053]`. Port 53 alone is the shipped default.
- Benign risks: a real reverse proxy sending `X-Forwarded-For` with a private
  client address does not alert (only loopback claims do); a single-page app
  with 40+ distinct API paths per minute could trip the sweep rule (tune
  `path_sweep_threshold`).

## Verified by

`tests/test_app_detector.py` (parsers, malformed input, every finding,
thresholds, windows, clipping, bounds), kernel tests (watched vs unwatched
ports, two segments per flow, padding, 512-byte cap, strict loader args,
end-to-end DNS + HTTP alerts), and the lab harness scenarios `dns_axfr`,
`dns_any`, `dns_version`, `dirb`, `nikto`, `nse`, `spoof`.

## Lab findings (2026-12-09)

The first lab run scored 17/18: `nikto` raised `http_path_sweep` and
`http_recon_path` but not `http_scanner_ua`. A capture of a 15-second Nikto
2.6.1 run showed why: 6437 of 6560 requests carried
`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/142.0.6280.45 Safari/537.36`,
and the other 121 a Shellshock (CVE-2014-6271) payload, `() { :; }; echo ...`,
as the User-Agent; "Nikto" appeared only inside 37 query strings. The
expectation was wrong, not the detector: Nikto stopped announcing itself.
The `nikto` scenario now expects the two behavioural findings, which caught
it within a second, and a new `nse` scenario (`nmap --script http-title`,
User-Agent `Mozilla/5.0 (compatible; Nmap Scripting Engine; ...)`) keeps the
User-Agent rule under test. This is the argument for behaviour over
self-identification: the name-based rule missed a mainstream scanner, the
path rules did not.

