"""Signature-based scan detection: classify probes by TCP flags, alert per source (Phase 2).

A port scanner sends one packet per port and reads the reply. Which flags it
sets decides what the reply reveals, and each choice is a recognisable signature:

  probe   flags        open port replies     closed port replies   nmap
  SYN     S            SYN-ACK               RST                   -sS
  FIN     F            nothing               RST                   -sF
  NULL    (none)       nothing               RST                   -sN
  Xmas    F P U        nothing               RST                   -sX
  Maimon  F A          nothing (BSD quirk)   RST                   -sM
  ACK     A            RST (both: maps firewall rules, not ports)  -sA

FIN/NULL/Xmas work because RFC 793 says a closed port answers any segment
without RST with a RST, while an open port silently drops a segment that has
no SYN, RST or ACK. Silence therefore means "open OR filtered".

Only the first packet of a flow is classified (a FIN closing a real
connection is not a probe), and only for flows a remote started. A SYN whose
handshake the kernel later verifies is a client, not a probe, so its port is
withdrawn from the evidence (ADR-0001/0009). An alert fires when one source
probes `port_threshold` distinct ports with the same probe type inside
`window_seconds`.

Some flag combinations no TCP stack ever sends (SYN+FIN, SYN+RST, all six
flags set). One such packet is enough to alert: there is no benign explanation.

Memory is bounded: at most `max_sources` tracked (source, type) pairs, LRU,
and at most `MAX_PORTS` ports remembered per pair.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum

from pwdog.config_manager import SignatureConfig
from pwdog.flow_table import ACK, FIN, PSH, RST, SYN, URG, Addr, Flow, FlowState, Packet

MAX_PORTS = 1024
SAMPLE_PORTS = 10
CORE = FIN | SYN | RST | PSH | ACK | URG  # ECE/CWR are congestion bits, not probe signatures


class ProbeType(Enum):
    SYN = "syn_scan"
    FIN = "fin_scan"
    NULL = "null_scan"
    XMAS = "xmas_scan"
    MAIMON = "maimon_scan"
    ACK = "ack_scan"
    INVALID = "invalid_flags"


def classify(flags: int) -> ProbeType | None:
    """Map the flags of a flow's first packet to a probe type, or None."""
    f = flags & CORE
    if (f & SYN and f & (FIN | RST)) or f == CORE:
        return ProbeType.INVALID
    if f == SYN:
        return ProbeType.SYN
    if f == 0:
        return ProbeType.NULL
    if f == FIN:
        return ProbeType.FIN
    if f == FIN | PSH | URG:
        return ProbeType.XMAS
    if f == FIN | ACK:
        return ProbeType.MAIMON
    if f == ACK:
        return ProbeType.ACK
    return None  # e.g. SYN-ACK backscatter, RST, PSH-ACK mid-stream


def probe_type(pkt: Packet, flow: Flow) -> ProbeType | None:
    """The probe type of `pkt` if it opens a flow a remote started, else None.

    Shared by the fast (signature) and slow detectors so both judge exactly
    the same packets: a flow's first packet, sent by its initiator, on a flow
    that is not ours and not kernel-verified.
    """
    if flow.packets != 1 or flow.initiator != pkt.src:
        return None
    if flow.state in (FlowState.LOCAL_INITIATED, FlowState.VERIFIED):
        return None
    return classify(pkt.flags)


@dataclass
class _Track:
    first_seen: float
    last_seen: float
    ports: OrderedDict[int, float] = field(default_factory=OrderedDict)  # port -> first seen
    ttls: set[int] = field(default_factory=set)
    windows: set[int] = field(default_factory=set)
    probes: int = 0
    alerted_at: float | None = None
    alerted_ports: int = 0


@dataclass(frozen=True)
class Alert:
    type: str
    src: Addr
    ts: float
    distinct_ports: int
    sample_ports: list[int]
    probes: int
    first_seen: float
    ttl_values: list[int]
    window_values: list[int]
    reason: str
    extra: dict[str, object] = field(default_factory=dict)  # detector-specific evidence

    def as_dict(self) -> dict[str, object]:
        return self.extra | {
            "event": "alert",
            "type": self.type,
            "src": str(self.src),
            "ts": round(self.ts, 6),
            "distinct_ports": self.distinct_ports,
            "sample_ports": self.sample_ports,
            "probes": self.probes,
            "duration": round(self.ts - self.first_seen, 3),
            "ttl_values": self.ttl_values,
            "window_values": self.window_values,
            "reason": self.reason,
        }


class SignatureScanDetector:
    def __init__(self, config: SignatureConfig) -> None:
        self.cfg = config
        self._tracks: OrderedDict[tuple[Addr, ProbeType], _Track] = OrderedDict()

    def observe(
        self, pkt: Packet, flow: Flow, ts: float, ttl: int = 0, window: int = 0
    ) -> Alert | None:
        """Feed one packet after the flow table has seen it. Returns an alert or None."""
        if not self.cfg.enabled:
            return None
        kind = probe_type(pkt, flow)
        if kind is None:
            return None

        key = (pkt.src, kind)
        track = self._tracks.pop(key, None)
        if track is None:
            while len(self._tracks) >= self.cfg.max_sources:
                self._tracks.popitem(last=False)
            track = _Track(first_seen=ts, last_seen=ts)
        self._tracks[key] = track
        track.last_seen = ts
        track.probes += 1
        if len(track.ttls) < 16:
            track.ttls.add(ttl)
        if len(track.windows) < 16:
            track.windows.add(window)
        # Slide the window: forget ports first probed too long ago.
        horizon = ts - self.cfg.window_seconds
        while track.ports and next(iter(track.ports.values())) < horizon:
            track.ports.popitem(last=False)
        if pkt.dport not in track.ports and len(track.ports) < MAX_PORTS:
            track.ports[pkt.dport] = ts

        if kind is ProbeType.INVALID:
            return self._maybe_alert(
                pkt.src, kind, track, ts, "flag combination no TCP stack sends"
            )
        if len(track.ports) >= self.cfg.port_threshold:
            return self._maybe_alert(
                pkt.src,
                kind,
                track,
                ts,
                f"{len(track.ports)} distinct ports in {self.cfg.window_seconds}s "
                "without a completed handshake",
            )
        return None

    def handshake_verified(self, src: Addr, dport: int) -> None:
        """The kernel confirmed a real connection: that port was a client's, not a probe."""
        track = self._tracks.get((src, ProbeType.SYN))
        if track is not None:
            track.ports.pop(dport, None)

    def _maybe_alert(
        self, src: Addr, kind: ProbeType, track: _Track, ts: float, reason: str
    ) -> Alert | None:
        # One alert per scan, not per packet: re-alert only after the cooldown,
        # or when the scan has doubled in size since the last alert.
        n = len(track.ports)
        if track.alerted_at is not None:
            cooled = ts - track.alerted_at >= self.cfg.cooldown_seconds
            if not cooled and n < 2 * track.alerted_ports:
                return None
        track.alerted_at = ts
        track.alerted_ports = n
        return Alert(
            type=kind.value,
            src=src,
            ts=ts,
            distinct_ports=n,
            sample_ports=sorted(track.ports)[:SAMPLE_PORTS],
            probes=track.probes,
            first_seen=track.first_seen,
            ttl_values=sorted(track.ttls),
            window_values=sorted(track.windows),
            reason=reason,
        )
