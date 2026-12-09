# ADR-0022: A scored test matrix with one source address per cell, and connections open at start-up are never probes

- Status: accepted (2026-12-09)
- Replaces in v1: "validated against Nmap (`-sS`, timing variants) and hping3", run by hand, with "some false positives" and no record of which
- Implements: Phase 11 (testing matrix and false-positive tuning)

## Context

Phases 2-10 each ended with the 19-scenario harness: one scan per detector,
all from Kali's own address, plus one benign scenario. That proves each rule
fires once. It does not answer the questions an interviewer or an operator
asks:

- Which scan types and speeds are caught, and how fast?
- What does each evasion trick do to detection?
- What is *not* covered?
- How often does normal traffic raise an alert?

Two things made the old harness unable to answer them. First, every
scenario shared one source address, so the detectors' per-source state
(60-second windows, cooldowns, the hour-long slow-scan ledger) leaked from
one scenario into the next. A result depended on the order the scenarios
ran in. Second, the benign side was 20 connections to one port.

## Decision

**Matrix.** `scripts/harness.py` gains suites. `core` is the old 19
scenarios. The others:

| Suite | What it checks |
|---|---|
| `matrix` | Six TCP scan types (SYN, FIN, NULL, Xmas, ACK, Maimon) at Nmap timings T1 to T5: 30 cells |
| `evasion` | Decoys, 16-byte fragments, padding, source port 53, bad checksums, a scan delay just under and just over the fast detector's rate, one port under the threshold, and UDP/SCTP/IP-protocol scans |
| `hping` | Hand-made flag sets, ECN-setup SYNs, same-port retries, ICMP and UDP |
| `benign` | Browsing, a page-heavy visit, health checks, a user trying a few services, DNS lookups, retries to a closed port |
| `local` | Run on the sensor host itself: HTTPS fetches and name lookups, so the replies from the internet are tested too |

Every spoofed scenario gets its own unused lab address from a pool, so
cells don't share detector state and slow cells can run side by side.
Nmap 7.94 can't route from a foreign `-S` address ("failed to determine
route"). So the harness adds each source as a /32 alias on the attacker's
lab NIC for the duration of its scan, then removes it. Replies then come
back as they would to a real scanner. Sources and the target are checked
against the lab subnet.

Scoring takes, for each scenario, the alerts from its own sources inside its
time window:

- An attack passes when it raised exactly its expected types. With decoys,
  every source must be reported.
- A benign scenario passes when it raised nothing.
- Alerts from addresses no scenario used are "stray" and fail the run.
- The time from the start of a scan to its first alert is reported.

Scans that v2 does not detect (UDP, SCTP, IP protocol, ICMP) are recorded
as INFO rows: what fired, not scored. They are listed as known gaps
instead of being left out.

**False positive found: restarts.** The flow table starts empty. After a
restart, which the Phase 10 service does on failure, on upgrade and on
`systemctl restart`, the next packet of every connection that was already
open is the first packet the sensor sees on that flow. A peer closing those
connections sends FIN+ACK, one per local port. That is exactly a Maimon
probe, and ten of them from one address raise `maimon_scan`. The kernel
test reproduces it: 12 held connections plus a restart gave a
`maimon_scan` alert before the fix.

Fix: at start-up the sensor reads `/proc/net/tcp` and `/proc/net/tcp6`.
These list every TCP socket in the network namespace, whoever owns it, and
need no privilege. Every connection still open (ESTABLISHED, FIN_WAIT,
CLOSE_WAIT, TIME_WAIT and the other closing states) is put in the flow
table as pre-existing. Its packets are never probes. It earns the peer no
verified identity, because the sensor never saw that handshake. The
`started` event reports how many connections were seeded
(`existing_connections`).

## Consequences

- The results are a table someone can read: detection per scan type and
  speed, latency, evasion behaviour, explicit gaps, and false positives
  from realistic traffic. Cloud dry run (netns, real nmap):
  - 44/44 scenarios passed, 37/37 attacks detected, 0 alerts from 6
    benign scenarios.
  - Median time to first alert is 0.1 s. T1 takes 135 s: the slow ledger
    needs 8 ports, 15 s apart.
  - Lab results are in `notes/harness/`.
- Restarting the service no longer turns busy peers into scanners.
- Still open: a flow evicted after `verified_timeout` (600 s of total
  silence) and then closed by its peer looks new again. That needs 10 or
  more such connections from one address within a minute. It is rare,
  documented, and not fixed.
- The harness needs root on Kali to add and remove the aliases. That's
  the same `sudo python3` it already runs as. The pool must be unused lab
  addresses.
