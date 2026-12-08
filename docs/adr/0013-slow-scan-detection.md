# ADR-0013: Slow scans are caught by a second, cheap ledger, not a wider rate window

- Status: accepted (2026-12-09)
- Replaces in v1: the "inter-arrival time" check in behavioral detection (per-IP timestamp lists, same window as everything else)

## Context

The signature detector (ADR-0012) alerts on 10 distinct ports inside 60 s.
nmap's timing templates exist to beat exactly that: `-T1` ("sneaky") waits
15 s between probes and `-T0` ("paranoid") 5 minutes, so no 60-second window
ever holds more than 4 ports. Widening the fast window to an hour would make
every burst detector slower to forget, inflate state for every source, and
turn benign bursts (a client retrying a few ports) into alerts.

## Decision

- A separate `SlowScanDetector` keeps, per source, `{port: last probe time}`
  (≤1024 ports) and the last 64 probe times, for `window_seconds` (3600).
- It judges the same packets as Phase 2 (shared `probe_type()`: first packet
  of a remote-started, unverified flow), pooling probe types: a SYN on 21 and
  a FIN on 22 are two ports of one survey. `invalid_flags` stays Phase 2's.
- Alert `slow_scan` when **all** hold:
  1. ≥ `port_threshold` (8) distinct unanswered ports inside the window;
  2. those probes span more than the fast detector's window (a burst is the
     fast detector's call, even before it reaches its own threshold);
  3. the fast detector has not alerted on this source in the last window.
- One alert per `cooldown_seconds` (3600). No early re-alert when the count
  doubles: a slow scan is one long event, and doubling would let a later
  fast burst from the same source re-fire the slow alert.
- Kernel-verified handshakes withdraw their port, as in Phase 2.
- The alert reports the **mean gap** and its **coefficient of variation**
  (stdev / mean). A scanner on a timer shows CV ≈ 0 (`-T1`: 15 s, 0.0);
  people and real clients are irregular. This is evidence for the analyst,
  not a trigger: jitter costs an attacker nothing.

## Consequences

- `-T1` with ≥8 ports alerts after about 2 minutes. `-T0` with ≥8 ports
  alerts after about 35 minutes, as long as it finishes within the hour;
  slower than one probe per 450 s is a known miss (raise `window_seconds`).
- A source the fast detector caught is not re-reported as slow for an hour.
- Distributed slow scans (many sources, few ports each) remain invisible per
  source: recorded as a known miss, as in ADR-0012.
- Memory: ≤ `max_sources` × (1024 ports + 64 times); LRU by last activity.

## Verified by

`tests/test_slow_scan_detector.py` (paced scan, burst exclusion, fast-alert
suppression, ageing, verified withdrawal, cooldown, bounds) and the lab
harness scenario `slow` (`nmap -sS -T1`, 12 ports).
