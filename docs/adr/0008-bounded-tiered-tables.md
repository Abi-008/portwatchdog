# ADR-0008: Bounded flow and source tables with attack-resistant eviction

- Status: accepted (2026-10-24)

## Context

Every table the sensor keeps is sized by attacker-controlled input. Unbounded,
a SYN flood exhausts memory. Bounded with plain LRU, an attacker can *flush*
state: fill the table with junk so the records that matter fall out.

## Decision

- **Flow tiers.** SHORT (SYN_SEEN, HALF_OPEN, NO_HANDSHAKE, OTHER) → MEDIUM
  (ACK_SEEN, LOCAL_INITIATED) → VERIFIED. When full, evict from the lowest
  non-empty tier, LRU within it. Spoofed traffic can only create SHORT flows,
  so it can only push out other SHORT flows.
- **Evidence lives in per-source summaries**, updated on every packet
  (distinct ports, flag combinations, handshakes verified). Expiring or
  evicting a flow never erases evidence, which is also what catches slow scans.
- **Source eviction = least evidence among the 32 oldest.** Plain LRU lets an
  attacker spray single packets from fresh spoofed addresses until their own
  summary is the oldest and gets evicted. Sampling the 32 oldest and dropping
  the one with the fewest distinct ports keeps the real scanner. Cost: O(32).
- Ports per source are capped (4096) to bound memory per summary.
- Eviction and expiry are counted, so pressure on the tables is visible.

## Consequences

Memory is fixed by config (`max_flows`, `max_sources`). A test proves the
design: with a sample of 1 (plain LRU) the flush attack succeeds; with 32 it fails.
