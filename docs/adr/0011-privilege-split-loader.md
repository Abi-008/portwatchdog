# ADR-0011: A tiny C loader holds the capabilities, then drops them; Python never has any

- Status: accepted (2026-12-08)
- Refines: ADR-0004 (maps as the interface), ADR-0010 (capability set)
- Replaces in v1: root Python sniffer + `subprocess.run(["portwall", "block-ip", ip])`

## Context

Something has to load the BPF programs and attach XDP, which needs
`CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`. If that "something" is the
Python sensor, then all of Python (the interpreter, every import, every parser
of attacker-controlled data) runs with those capabilities for its whole life.

Two kernel facts make a better split possible:

1. Capabilities are checked when a BPF map or program is **created** or
   **attached**. Since Linux 6.5, reading and updating a map through an fd
   you already hold needs no capability.
2. An XDP program attached through a **BPF link** stays attached only while
   some process holds the link fd. When the holder exits, for any reason,
   the kernel detaches it.

## Decision

- `pwdog-loader` (C, ~400 lines, libbpf skeleton) is the only binary with
  file capabilities (`cap_bpf,cap_net_admin,cap_perfmon=ep`), installed
  root-owned, mode 0750, in `/usr/local/libexec/pwdog/`.
- It loads, attaches XDP to one interface (link-based) and the `tp_btf`
  verification tracepoint, then **drops every capability and sets
  no_new_privs** before touching any event. Its privileged window is milliseconds.
- The unprivileged Python sensor starts it with a fixed argv (no shell), reads
  JSON lines from its stdout, and writes a 3-command line protocol to its stdin:
  `block <ip> <ttl>`, `unblock <ip>`, `stats`. The loader validates each line
  with `inet_pton`/`strtoul`, rejects lines over 127 bytes, and enforces
  TTL 1..86400 s, so every block expires (ADR-0005).
- When stdin closes, or the loader dies (even SIGKILL), the link closes, XDP
  detaches and all blocks vanish: the host **fails open**.

## Consequences

- An exploit in Python's packet handling gains no capabilities at all. An
  exploit in the loader after setup gains none either; only the setup code
  runs privileged, and it parses no network input.
- ADR-0004's "maps are the interface" holds in spirit: Python's decisions
  reach the kernel map through the loader, by a protocol that can express
  nothing but bounded blocks.
- Needs kernel >= 6.5 for capability-free map updates (pwdog-dev runs 7.0).
- Fail-open is a deliberate choice: a crashed sensor must not lock the
  defender out of its own network. The cost is that a crash also lifts blocks.
- Known limitation: XDP sees ingress only. Outbound connections show up
  as their SYN-ACK replies (flow state OTHER). Egress tracking via the
  tracepoint's SYN_SENT transition is planned for Phase 2.

## Verified by

`tests/test_bpf_integration.py` (root, private network namespaces):
probes reported with correct fields, `CapEff/CapPrm/CapAmb == 0` and
`NoNewPrivs == 1` on the running loader, block/unblock, TTL expiry, malformed
IHL and fragment counters, kernel-verified handshake vs closed port, and XDP
detached after `SIGKILL`.
