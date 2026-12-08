# ADR-0014: XDP reports every IP fragment; userspace flags tiny/overlapping pieces and rebuilds the hidden TCP header

- Status: accepted (2026-12-09)
- Replaces in v1: "fragmentation reassembly + evasion check" in behavioral detection (Scapy, after capture, full reassembly in Python)

## Context

An IP datagram larger than the link MTU travels as fragments: same IP ID,
an offset in 8-byte units, and a more-fragments (MF) flag on all but the
last. The receiving kernel reassembles them **after** XDP runs, so XDP is the
only point on the host that sees each piece exactly as sent. Two evasions
live in that gap (RFC 1858, RFC 3128):

- **Tiny fragments** (`nmap -f`): the TCP header is split into 8-byte pieces,
  so the flags (byte 13) are not in the first fragment. A per-packet filter
  never sees a SYN or FIN. No real stack does this: the minimum IPv4 MTU (68)
  leaves 40 payload bytes in a first fragment.
- **Overlaps**: two pieces claim the same bytes with different contents.
  Stacks disagree on which copy wins, so an IDS and its host can rebuild
  different packets.

Phase 1 also had a real bug here: a first fragment carrying 8 bytes of TCP
sits in a frame Ethernet pads to 60 bytes, so the parser's 20-byte bounds
check passed and it read the **padding** as TCP flags.

## Decision

- XDP emits a `fragment` event for every IPv4 fragment (MF set or offset ≠ 0)
  and for IPv6 packets with a Fragment header: datagram key (src, dst, proto,
  ID), offset, length, MF, TTL and the first 24 payload bytes (enough for TCP
  bytes 0..13 even when cut into 8-byte pieces). A fragment never produces a
  `packet` event.
- The TCP path now checks the header against the **IP length**, not the frame
  length (`doff*4 <= ip_len - ihl`), fixing the padding bug.
- IPv6 extension headers (hop-by-hop, routing, destination options, AH) are
  walked, at most 6; TCP behind them is parsed and flagged `FRAG_EXT`. A
  longer chain is counted as malformed.
- Payload bytes are attacker data: the loader prints them as hex only.
- Python's `FragmentReassembler` keeps per-datagram piece ranges and the
  first 24 header bytes (≤ `max_datagrams`, ≤64 pieces each, expiring after
  `timeout_seconds` = 30, Linux's `ipfrag_time`). It flags:
  - `tiny_fragment`: a TCP first fragment shorter than 20 bytes;
  - `fragment_overlap`: a piece intersecting an earlier one, unless it is an
    identical retransmission.
- Once TCP bytes 0..13 are known, the hidden segment is rebuilt and sent
  through the flow table and the signature/slow detectors like any other
  probe; its alerts carry `via_fragments: true`.
- `FragmentDetector` alerts on the first evasive datagram per source (one is
  conclusive), then on doubling or after `cooldown_seconds`.

## Consequences

- `nmap -f` raises `tiny_fragment` **and** the scan type it hid (`syn_scan`).
- Full payload reassembly is not done: only the header matters for scan
  detection, and copying whole fragments to userspace would let a fragment
  flood drive the ring buffer. Application-layer checks (Phase 4) see
  reassembled data through the normal stack instead.
- First copy wins in our rebuild; the overlap alert already says the copies
  disagree, which is the actionable fact.
- Legit fragmented traffic (large UDP/DNS) produces events but no alerts.

## Verified by

`tests/test_fragment_detector.py`, kernel tests (tiny pieces + padding,
IPv6 extension headers and Fragment header, over-long chains, sensor
end-to-end through `nmap -f`-shaped frames and an overlap), and the lab
harness scenarios `frag` (`nmap -sS -f`) and `overlap` (`scripts/frag_probe.py`).
