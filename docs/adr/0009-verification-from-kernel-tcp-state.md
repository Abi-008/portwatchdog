# ADR-0009: A source is verified only by the kernel's TCP state machine

- Status: accepted (2026-10-24)
- Builds on: ADR-0001

## Context

ADR-0001 hard-blocks only verified sources. The tempting shortcut is to call
a flow verified when the sensor *sees* the third ACK. But an ACK on the wire
proves nothing by itself: a blind attacker can send one, and the sensor may
miss packets. The kernel's TCP stack is what actually checks that the ACK
number equals our ISN + 1.

## Decision

A flow becomes VERIFIED only when the kernel reports the socket moving
SYN_RECV → ESTABLISHED, via the `sock:inet_sock_set_state` tracepoint (an eBPF
program attached to it, events to Python through the ring buffer). The flow
table's `mark_verified()` is the only path to the VERIFIED state; packet
observation stops at ACK_SEEN.

## Consequences

- Verification is exactly as strong as the kernel's own sequence-number check.
- Needs `CAP_BPF` + `CAP_PERFMON` for the tracepoint, in addition to XDP's caps.
- Only connections to ports that are actually listening can verify. A scan of
  closed ports never verifies, which is the intended behavior.
