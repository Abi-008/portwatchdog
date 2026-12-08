# ADR-0001: Hard-block only sources that completed a TCP handshake

- Status: accepted (2026-09-27)
- Replaces in v1: auto-block on any detection (`notifier`/`portwall block-ip <src>`)

## Context

An IPv4 source address is a field the sender writes. Nothing on the path checks
it. A SYN, FIN, NULL or Xmas probe needs no reply to be useful to a scanner, so
the scanner can put **any** address in that field: decoys (`nmap -D`), a fully
spoofed source (`hping3 -a`), or an idle scan that blames a third host (`nmap -sI`).

v1 blocked whatever address appeared in a detected scan. That turns the IPS into
a weapon: an attacker sends a few spoofed SYNs "from" the defender's gateway or
DNS resolver, and v1 cuts the defender off its own network. This is a
self-inflicted denial of service, and it is the central flaw this rebuild fixes.

A completed three-way handshake is different. To finish it, the client must
echo the server's initial sequence number (ISN) + 1 in its ACK. The ISN is a
32-bit value the server chose and sent only to the claimed address. Unless the
attacker is on-path, they never see it, and guessing it is a 1-in-2^32 shot per
try (RFC 6528 makes ISNs unpredictable). So an ESTABLISHED connection is proof
that the source address can receive packets: it is **verified**.

## Decision

Enforcement severity depends on how much the source address is proven:

| Source state | Allowed response |
|---|---|
| Unverified (pre-handshake probes only) | Alert, rate-limit, short TTL soft block at most |
| Verified (completed handshake, ADR-0009 later) | Hard block with TTL (ADR-0005) |
| On the allowlist (gateway, resolver, admin host) | Never blocked, whatever the evidence |

The default mode is `alert_only`; `enforce` must be switched on explicitly.

## Consequences

- A fully spoofed scan can never make us block an innocent address for long.
- A careful scanner that never completes a handshake is detected but not hard
  blocked. That is a deliberate trade: we accept a miss in enforcement rather
  than a false block. It is recorded as a known limitation in the README.
- We need per-flow state to know whether a handshake finished (ADR-0003).

## Alternatives rejected

- **Block every detected source (v1).** Spoofable, see above.
- **SYN cookies only.** They protect the listener's memory, not the blocklist.
