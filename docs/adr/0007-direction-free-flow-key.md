# ADR-0007: Direction-free flow key; the initiator is stored in the record

- Status: accepted (2026-10-24)

## Context

A TCP connection's packets travel both ways: A:40000→B:22 and B:22→A:40000.
Keying flows by (src, sport, dst, dport) as seen on the packet creates two
records for one connection, and the handshake state (SYN out, SYN-ACK back,
ACK out) is split across them.

## Decision

The key is the protocol plus both endpoints **sorted**, so both directions map
to the same flow. Who started the connection is recorded in the flow as
`initiator`, taken from the first packet.

## Consequences

One lookup per packet finds the whole conversation. "Who initiated" is what
decides whether a remote host is probing us (remote initiator) or answering
us (local initiator, no evidence recorded against it).
