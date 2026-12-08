# ADR-0003: Track state per flow, not counters per IP

- Status: accepted (2026-09-27)
- Replaces in v1: per-source-IP counters and timers in the behavioral detector

## Context

v1 counted packets per source IP inside a time window. That has two failure modes:

- **Slow scans** (`nmap -T0/-T1`, one probe every 5 to 300 seconds) never fill a
  window, so they are missed.
- **Benign bursts** (a browser opening many connections) look like a scan, so they
  are false positives. v1's report lists false positives as a known limitation.

What separates a scan from normal traffic is not the packet count but what
happens to each connection attempt: a scanner touches many distinct ports and
never completes most handshakes; a client completes them.

## Decision

Keep a flow table keyed by the 5-tuple (protocol, addresses, ports) with an
explicit TCP state per flow (SYN_SEEN, HALF_OPEN, ESTABLISHED, ...), plus a
per-source summary of evidence (distinct ports touched, handshakes completed,
flag combinations seen). Detectors read the summaries. Memory is bounded and
eviction is designed so that an attacker cannot flush evidence by flooding new
flows (details in later ADRs, Phase 1).

## Consequences

- Slow scans accumulate evidence across long timeouts instead of per window.
- The handshake state also feeds ADR-0001 (verified vs unverified sources).
- The table is an attack surface: it must be bounded and eviction-resistant.
