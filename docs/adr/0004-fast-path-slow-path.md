# ADR-0004: Fast path in the kernel, slow path in Python, joined by BPF maps

- Status: accepted (2026-09-27)
- Replaces in v1: Scapy sniffing every packet in Python, then a CLI subprocess to block

## Context

Python can't keep up with line-rate packet processing, and in v1 every packet
crossed into userspace before any decision. Blocking took a further hop: Python
→ `subprocess.run(["portwall", ...])` → character device → kernel module.

Some decisions are cheap and must be instant (is this source on the blocklist?
which TCP flags are set?). Others need context and judgment (has this source
probed 40 ports over an hour? is it verified? is it allowlisted?).

## Decision

- **Fast path (XDP, kernel):** parse headers with bounds checks, drop sources in
  the blocklist map, classify flag combinations, and push compact events to
  userspace through a BPF ring buffer.
- **Slow path (Python, userspace):** flow table, detectors, verification gate,
  enforcement policy, logging. It writes decisions back by updating the
  blocklist map (with an expiry, ADR-0005).
- The **maps are the only interface** between the two. No CLI subprocess, no
  shell, no rule strings for the kernel to parse.

## Consequences

- A blocked packet is dropped in the driver without ever reaching Python.
- The kernel side stays small enough for the verifier and to reason about.
- The event format between kernel and Python is a versioned schema (event schema v1).
