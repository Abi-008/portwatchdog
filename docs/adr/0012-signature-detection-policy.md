# ADR-0012: Signature detection classifies first packets of remote-started flows, per source and probe type

- Status: accepted (2026-12-08)
- Replaces in v1: `signature_scan_detector.py` (per-IP port set + timestamps list, unbounded, no handshake awareness)

## Context

A scan probe is the *first* packet a remote host sends to one of our ports.
Its flags decide what the reply reveals, so each scan type has a fixed
signature (SYN, FIN, NULL, Xmas, Maimon, ACK). v1 classified every packet,
kept unbounded per-IP state, and could not tell a SYN scan from a client
opening many real connections, one source of its false positives.

Two complications come from XDP seeing **ingress only**:

1. Our own outbound connections show up first as the server's SYN-ACK, then
   its ACKs. Without help, they look like a remote-started flow, and their ACKs
   like ACK-scan probes.
2. Tracepoints are machine-wide: sockets in other network namespaces (other
   containers, other interfaces) fire them too.

## Decision

- Classify only a flow's **first packet**, and only if a **remote** started it.
  The packet after it (e.g. a FIN closing a real connection) is never a probe.
- Alert when one source probes `port_threshold` (10) distinct ports with the
  same probe type within `window_seconds` (60). One alert per scan; re-alert
  only after `cooldown_seconds` (300) or when the port count doubles.
- **Withdraw** a port from SYN evidence when the kernel verifies its handshake
  (ADR-0009): real clients are not scanners.
- Flag combinations no stack sends (SYN+FIN, SYN+RST, all six flags) alert on
  the first packet.
- **Egress awareness without egress capture:** the same `tp_btf` tracepoint
  reports SYN_SENT → ESTABLISHED (we connected out). The flow table re-marks
  that flow LOCAL_INITIATED, and SYN-ACKs that arrive unsolicited (state
  OTHER) never count as evidence against their sender.
- The tracepoint filters on the loader's **network-namespace inode** (a
  read-only constant set before load), and Python also checks the address is local.
- State is bounded: LRU over (source, type) pairs, ≤1024 ports each.
- Alerts never block anything here. Enforcement is the verification gate's job (Phase 9).

## Consequences

- Slow scans (one probe per >6 s) stay under the 60 s window. That's
  deliberate: they are the behavioral detector's job (Phase 3), not a reason
  to widen the window and raise false positives.
- Distributed scans (many sources, few ports each) are invisible per source.
  Recorded as a known miss.
- An outbound connection idle past `unverified_timeout` whose next server ACK
  arrives counts as one ACK probe. Ten distinct ones from the same server in
  60 s would be needed to alert; recorded as a theoretical false positive.

## Verified by

Unit tests (`tests/test_signature_scan_detector.py`), kernel end-to-end
(`test_sensor_raises_xmas_scan_alert_end_to_end`,
`test_outbound_connection_is_reported_as_local`), and the lab harness
(`scripts/harness.py`: nine scenarios from Kali, including a benign one).
