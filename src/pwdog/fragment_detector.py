"""Fragmentation evasion: track IP fragments, flag the tricks, rebuild the hidden probe (Phase 3).

Fundamentals. A link has a maximum frame size (MTU, 1500 bytes on Ethernet).
A bigger IP datagram is cut into fragments: each carries the same IP
identification, an offset (in 8-byte units) saying where its bytes belong,
and a more-fragments (MF) flag that is set on every piece but the last. The
receiver's kernel buffers the pieces and rebuilds the datagram before TCP
ever sees it.

Attackers use that in two ways:

  tiny fragments   (RFC 1858) Cut the TCP header itself across fragments.
                   `nmap -f` sends 8 bytes per piece, so the first fragment
                   holds only the ports and sequence number; the flags sit
                   in byte 13, in the second piece. A filter or IDS that
                   reads one packet at a time never sees a SYN or a FIN.
                   No real stack does this: the smallest legal MTU (68)
                   still leaves 40 payload bytes in a first fragment, so a
                   TCP first fragment under 20 bytes is always deliberate.

  overlaps         (RFC 1858, RFC 3128, "teardrop") Send two pieces whose
                   byte ranges overlap. Operating systems disagree on which
                   copy wins, so an IDS and the host it protects can rebuild
                   two different packets: the IDS sees port 80, the host
                   gets port 22. Legitimate traffic never overlaps; an
                   identical retransmitted piece is not counted.

XDP sees each piece before the kernel reassembles it (ADR-0014). The loader
hands us, per fragment: datagram key, offset, length, MF, and the first 24
payload bytes. Here we keep a small per-datagram record, report the two
tricks, and, for TCP, rebuild header bytes 0..13 from the pieces so the
probe they were hiding goes through signature detection like any other.

Memory is bounded: `max_datagrams` partial datagrams (oldest evicted), at
most MAX_PIECES pieces each, all forgotten after `timeout_seconds` (Linux
waits 30 s, net.ipv4.ipfrag_time, before dropping an incomplete datagram).

A datagram is retired the moment it is complete (the last piece, MF=0, has
arrived and the pieces cover every byte up to it), exactly as the receiving
kernel frees its reassembly queue. The 16-bit IP ID is then free to be
reused, and senders do reuse it: in the Phase 3 lab, 289 of 6000 `nmap -f`
probes carried an ID an earlier, already-complete probe had used. Keeping
the old record would read the new probe's pieces as overlapping the old
ones: a false positive on every such reuse. Retiring does not open an
evasion: a piece that arrives after completion starts a new datagram on the
target too, so it can never be reassembled into the old one.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from pwdog.config_manager import FragmentConfig
from pwdog.flow_table import Addr, Packet
from pwdog.ingest import FragmentEvent
from pwdog.signature_scan_detector import SAMPLE_PORTS, Alert

TCP = 6
MAX_PIECES = 64
HEAD = 24  # bytes of the L4 header we rebuild (matches the loader's copy)
TCP_MIN_HEADER = 20
FLAGS_AT = 13  # TCP header byte holding the flags
WINDOW_AT = 14

TINY = "tiny_fragment"
OVERLAP = "fragment_overlap"

DatagramKey = tuple[Addr, Addr, int, int]  # src, dst, proto, id


@dataclass
class _Datagram:
    first_seen: float
    ttl: int
    pieces: list[tuple[int, int]] = field(default_factory=list)  # [start, end) in bytes
    head: bytearray = field(default_factory=lambda: bytearray(HEAD))
    known: int = 0  # bitmask: which head bytes have arrived
    rebuilt: bool = False
    findings: set[str] = field(default_factory=set)
    total: int | None = None  # datagram length in bytes, once the MF=0 piece arrives

    def complete(self) -> bool:
        """True when the pieces cover [0, total) with no gap."""
        if self.total is None:
            return False
        reach = 0
        for start, end in sorted(self.pieces):
            if start > reach:
                return False
            reach = max(reach, end)
        return reach >= self.total


@dataclass(frozen=True)
class FragmentResult:
    findings: tuple[str, ...]  # TINY / OVERLAP raised by this piece (each once per datagram)
    probe: Packet | None  # the TCP segment's first 14 bytes, once they are all known
    ttl: int
    window: int
    dport: int | None  # destination port, if the pieces so far reveal it


@dataclass
class _Track:
    first_seen: float
    datagrams: int = 0
    ports: set[int] = field(default_factory=set)
    ttls: set[int] = field(default_factory=set)
    alerted_at: float | None = None
    alerted_count: int = 0


class FragmentReassembler:
    """Per-datagram bookkeeping. Does not rebuild payloads, only the TCP header."""

    def __init__(self, config: FragmentConfig) -> None:
        self.cfg = config
        self._dgrams: OrderedDict[DatagramKey, _Datagram] = OrderedDict()
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._dgrams)

    def observe(self, ev: FragmentEvent) -> FragmentResult:
        key = (ev.src, ev.dst, ev.proto, ev.frag_id)
        dg = self._dgrams.get(key)
        if dg is None:
            while len(self._dgrams) >= self.cfg.max_datagrams:
                self._dgrams.popitem(last=False)
                self.evicted += 1
            dg = self._dgrams[key] = _Datagram(first_seen=ev.ts, ttl=ev.ttl)
        found: list[str] = []
        start, end = ev.offset, ev.offset + ev.length

        if (
            ev.proto == TCP
            and ev.offset == 0
            and ev.more
            and ev.length < TCP_MIN_HEADER
            and TINY not in dg.findings
        ):
            found.append(TINY)

        duplicate = (start, end) in dg.pieces and self._same_bytes(dg, ev)
        if not duplicate:
            overlaps = any(s < end and start < e for s, e in dg.pieces)
            if overlaps and OVERLAP not in dg.findings:
                found.append(OVERLAP)
            if len(dg.pieces) < MAX_PIECES:
                dg.pieces.append((start, end))
            if not ev.more:
                dg.total = end
            # First copy wins for the header we rebuild; the finding above
            # already says the two copies disagree.
            for i, b in enumerate(ev.data):
                pos = ev.offset + i
                if pos < HEAD and not dg.known >> pos & 1:
                    dg.head[pos] = b
                    dg.known |= 1 << pos
        dg.findings.update(found)

        probe = None
        if ev.proto == TCP and not dg.rebuilt and self._have(dg, 0, FLAGS_AT + 1):
            dg.rebuilt = True
            h = dg.head
            probe = Packet(
                src=ev.src,
                sport=int.from_bytes(h[0:2]),
                dst=ev.dst,
                dport=int.from_bytes(h[2:4]),
                flags=h[FLAGS_AT],
            )
        window = (
            int.from_bytes(dg.head[WINDOW_AT : WINDOW_AT + 2])
            if self._have(dg, WINDOW_AT, WINDOW_AT + 2)
            else 0
        )
        dport = int.from_bytes(dg.head[2:4]) if self._have(dg, 2, 4) else None
        if dg.complete():
            # Reassembled on the target: the ID may now be reused (see module doc).
            del self._dgrams[key]
        return FragmentResult(tuple(found), probe, dg.ttl, window, dport)

    @staticmethod
    def _have(dg: _Datagram, lo: int, hi: int) -> bool:
        mask = ((1 << (hi - lo)) - 1) << lo
        return dg.known & mask == mask

    @staticmethod
    def _same_bytes(dg: _Datagram, ev: FragmentEvent) -> bool:
        for i, b in enumerate(ev.data):
            pos = ev.offset + i
            if pos < HEAD and dg.known >> pos & 1 and dg.head[pos] != b:
                return False
        return True

    def expire(self, now: float) -> None:
        horizon = now - self.cfg.timeout_seconds
        while self._dgrams:
            key, dg = next(iter(self._dgrams.items()))
            if dg.first_seen >= horizon:
                break
            del self._dgrams[key]


class FragmentDetector:
    """Turns reassembler findings into per-source alerts.

    One tiny or overlapping fragment is already conclusive (no benign stack
    sends either), so the first one alerts. After that, like Phase 2: one
    alert per cooldown, or sooner when the count of evasive datagrams doubles.
    """

    def __init__(self, config: FragmentConfig) -> None:
        self.cfg = config
        self.reassembler = FragmentReassembler(config)
        self._tracks: OrderedDict[tuple[Addr, str], _Track] = OrderedDict()

    def observe(self, ev: FragmentEvent) -> tuple[list[Alert], FragmentResult | None]:
        if not self.cfg.enabled:
            return [], None
        res = self.reassembler.observe(ev)
        alerts = []
        for finding in res.findings:
            alert = self._count(ev.src, finding, ev.ts, res)
            if alert is not None:
                alerts.append(alert)
        return alerts, res

    def _count(self, src: Addr, finding: str, ts: float, res: FragmentResult) -> Alert | None:
        key = (src, finding)
        track = self._tracks.pop(key, None)
        if track is None:
            while len(self._tracks) >= self.cfg.max_sources:
                self._tracks.popitem(last=False)
            track = _Track(first_seen=ts)
        self._tracks[key] = track
        track.datagrams += 1
        if res.dport is not None and len(track.ports) < 1024:
            track.ports.add(res.dport)
        if len(track.ttls) < 16:
            track.ttls.add(res.ttl)
        n = track.datagrams
        if track.alerted_at is not None:
            cooled = ts - track.alerted_at >= self.cfg.cooldown_seconds
            if not cooled and n < 2 * track.alerted_count:
                return None
        track.alerted_at = ts
        track.alerted_count = n
        reason = (
            "first fragment too short to hold the TCP header (RFC 1858 tiny fragment)"
            if finding == TINY
            else "fragments with overlapping byte ranges (RFC 1858/3128 overlap)"
        )
        return Alert(
            type=finding,
            src=src,
            ts=ts,
            distinct_ports=len(track.ports),
            sample_ports=sorted(track.ports)[:SAMPLE_PORTS],
            probes=n,
            first_seen=track.first_seen,
            ttl_values=sorted(track.ttls),
            window_values=[],
            reason=reason,
            extra={"datagrams": n},
        )

    def expire(self, now: float) -> None:
        self.reassembler.expire(now)
