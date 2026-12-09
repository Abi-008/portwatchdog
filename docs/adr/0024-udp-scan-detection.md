# ADR-0024: UDP scans are seen from both sides of the host: what arrives (XDP) and what our kernel answers (TCX egress)

- Status: accepted (2026-12-09)
- Replaces in v1: nothing. v1 never detected UDP scans; v2 listed them as a
  known gap (INFO rows in the Phase 11 matrix).

## Context

`nmap -sU` sends one datagram per port and reads the reply: a closed port
makes the target's kernel answer ICMP port unreachable, an open one may
answer with data, a filtered one stays silent. UDP has no handshake and no
flags, so one datagram is indistinguishable from a DNS query or an NTP
request. Only the pattern shows: one source touching many ports of this host.

Two things make the pattern hard to read on a real host:

1. **Our own conversations.** A resolver sends each lookup from a new random
   port. Every answer arrives on a different local port, so a DNS server we
   use "touches many of our ports" all day. Counting those would make every
   resolver a scanner.
2. **XDP sees only ingress.** It cannot tell an answer from a probe, because
   it never saw the question go out. It also never sees the kernel's reply to
   the probe.

## Decision

- **Ingress (XDP).** Every non-fragmented UDP datagram is a candidate. It is
  reported, as a compact event without payload, at most once a second per
  (source, destination, port) (`udp_seen`, LRU), unless it answers a
  datagram we sent.
- **Egress (new TCX program, `pwdog_egress`, same NIC).** Two jobs:
  - every UDP datagram we send is remembered in `udp_out` (LRU, keyed local
    address and port, peer address and port, refreshed at most once a
    second). An inbound datagram from P:p to our port L is a **reply** if we
    sent L → P:p within 180 s (conntrack's idea, without conntrack);
  - every ICMP/ICMPv6 port unreachable we send is reported with the
    **quoted** datagram's addresses and ports (RFC 792/4443 errors quote
    the offending header): our own kernel's statement that the port was
    probed and is closed. One that answers a late reply to our own lookup
    (socket already closed) is suppressed by the same `udp_out` check.
  - TCX is link-based like XDP: the kernel detaches it when the loader
    exits, so the fail-open property (ADR-0011) holds. It always returns
    `TCX_NEXT`: it never drops or changes a packet.
- **Fail quiet, not loud.** `udp_on` (a BPF global) is set only after the
  egress program attaches. Without egress there is no `udp_out`, and every
  DNS answer would look like a probe, so XDP then reports no UDP at all.
  Kernels without TCX (< 6.6) load the object without the egress program;
  TCP detection is unaffected. The loader's `ready` line and `pwdog status`
  say `egress tcx` or `off`.
- **Detector (`udp_scan_detector.py`).** Per source, the union of ports
  seen by either side, counted only for datagrams addressed to this host's
  own unicast addresses (multicast and broadcast are many hosts talking to a
  group, not one probing us):
  - `udp_scan`: ≥ 10 distinct ports in 60 s; re-alert after 300 s or when
    the count doubles (the Phase 2 rule);
  - `udp_slow_scan`: ≥ 8 distinct ports in an hour, spread over more than
    the fast window, and the fast rule did not fire on that source in that
    hour (the Phase 3 rule, ADR-0013);
  - `udp_traceroute` (low): ≥ 80% of the ports are in 33434-33534.
  - Evidence: `closed_ports` (confirmed by our ICMP), `empty_datagrams`
    (nmap's default probe carries no payload), TTLs, and
    `source_verifiable: false`.
- **Never a block (ADR-0001).** A UDP source address is never proven. The
  enforcement gate (ADR-0020) only acts on evidence from kernel-verified TCP
  connections, so UDP alerts cannot reach it by construction; a kernel test
  runs a UDP scan against the sensor in `enforce` mode and checks that
  nothing is blocked.

## Alternatives rejected

- **`tracepoint:icmp:icmp_send` instead of TCX.** Kernel 6.13+ only, IPv4
  only, and it would not see our outbound UDP, which the reply rule needs.
- **Conntrack lookups (`bpf_skb_ct_lookup`).** Needs nf_conntrack loaded and
  tracking every flow; the host may not run it, and it costs more than one
  LRU map we control.
- **Count only ICMP unreachables (no ingress).** Precise, but the kernel
  rate-limits ICMP errors per destination (`net.ipv4.icmp_ratelimit`,
  about one a second after a small burst), so a scan would take 10+ seconds
  to confirm, and open or filtered ports would never count.
- **Copy UDP payloads to userspace.** Not needed for the scan signal (which
  ports, how much data); payloads still go up for watched DNS ports
  (ADR-0015).

## Consequences

- `nmap -sU` is detected in its first burst (~0.1 s); `-T1` after the 8th
  port (~2 minutes), like the TCP slow scan.
- Ring-buffer cost: at most one event per (source, port) per second; a busy
  inbound stream to one port costs one event a second. The egress program
  does one LRU lookup per outbound UDP datagram and nothing for TCP beyond
  parsing the headers.
- Known limits: a fragmented UDP probe is seen only through the ICMP
  answer, which the kernel rate-limits (a host firewall that drops UDP
  silently is no problem: XDP runs before it and still counts the ports);
  a distributed scan (few ports per source) is
  invisible per source, as for TCP. Replies more than 180 s after our last
  datagram on that port pair count as probes (one port each, so they only
  matter if a peer answers on 10 of our ports within a minute).
- Privilege is unchanged: attaching TCX needs CAP_NET_ADMIN, which the
  loader already holds until it drops everything (ADR-0010); the systemd
  sandbox is unchanged (TCX attaches through `bpf()`, not netlink or an IP
  socket; ADR-0023).

## Verified by

`tests/test_udp_scan_detector.py` (parsing, config, fast/slow/traceroute
rules, re-alerts, closed-port evidence, bounds), kernel tests in
`tests/test_bpf_integration.py` (one event per port per second, ICMP
unreachable reported with the quoted ports, IPv6, 30 answered lookups and 5
late answers produce no event, a UDP scan in `enforce` mode alerts and
blocks nothing), and the lab `udp` harness suite.

## Lab result (2026-12-10, pwdog-dev, head 9169bc9)

- UDP suite: 15/15 (8 attacks, 6 benign, 0 stray), first alert 0.2-0.6 s
  (T2: 4.5 s, nmap spaces probes 0.4 s), `-T1` caught as `udp_slow_scan`
  at 135.2 s. `notes/harness/results-udp.md`.
- Full regression with UDP (`--suite all`): 85/85, 69/69 attacks, 0 of 12
  benign alerted, 0 stray. `notes/harness/results-full-udp.md`.
- Overhead over the 29-minute run: sensor 0.5 % CPU, 37 MB RSS, 557 UDP
  events, 130 port-unreachables, `ringbuf_full` 0. Service still holds 0
  capabilities and refuses IP sockets. The one `would_block` (Kali) came
  from its verified TCP app-layer evidence only, never from UDP.
