"""Per-flow TCP state and per-source evidence, with bounded memory (ADR-0003/0007/0008/0009).

Two tables:

* **Flows**, keyed direction-free by the 5-tuple, each with a TCP state. The
  state says how far the handshake got, which is what separates a scanner
  (many attempts, few completed) from a client.
* **Source summaries**, one per remote initiator, updated on *every* packet:
  distinct destination ports touched, TCP flag combinations seen, handshakes
  verified. Detectors read these. Because evidence lives here and not in the
  flows, evicting flows never erases evidence.

Both tables are bounded, and both are attack surfaces: an attacker who can
make us forget can scan "between" our memory. Hence:

* Flows are evicted from the **lowest tier first** (SHORT → MEDIUM →
  VERIFIED), LRU within a tier. A flood of spoofed SYNs (SHORT) can only push
  out other SHORT flows, never an established, verified connection.
* Sources are evicted by **least evidence among the oldest few**
  (`SOURCE_EVICTION_SAMPLE`). Pure LRU would let an attacker flush their own
  summary by spraying packets from fresh spoofed addresses; sampling the 32
  oldest and evicting the one with the fewest distinct ports keeps the real
  scanner's summary alive while staying O(32) per eviction.

Verification (ADR-0009) is never inferred from packets we see: a third ACK can
be forged blind if the attacker guesses nothing (the sensor may not even see
the SYN-ACK). Only the kernel's own TCP state machine reaching ESTABLISHED,
reported by the `sock:inet_sock_set_state` tracepoint, calls `mark_verified()`.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from pwdog.config_manager import FlowTableConfig

# TCP header flag bits (RFC 9293 §3.1)
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

SOURCE_EVICTION_SAMPLE = 32
MAX_PORTS_PER_SOURCE = 4096  # caps memory per source; beyond this, evidence is already overwhelming

Addr = ipaddress.IPv4Address | ipaddress.IPv6Address


class FlowState(Enum):
    SYN_SEEN = "syn_seen"  # remote sent SYN, nothing back yet
    HALF_OPEN = "half_open"  # we answered SYN-ACK, waiting for the final ACK
    NO_HANDSHAKE = "no_handshake"  # first packet had no SYN: FIN/NULL/Xmas/ACK probe
    OTHER = "other"  # unsolicited SYN-ACK etc. (backscatter)
    ACK_SEEN = "ack_seen"  # final ACK seen on the wire, NOT yet verified
    LOCAL_INITIATED = "local_initiated"  # we opened it (outbound connection)
    VERIFIED = "verified"  # kernel confirmed ESTABLISHED (tracepoint)


class Tier(Enum):
    SHORT = 0
    MEDIUM = 1
    VERIFIED = 2


TIER_OF = {
    FlowState.SYN_SEEN: Tier.SHORT,
    FlowState.HALF_OPEN: Tier.SHORT,
    FlowState.NO_HANDSHAKE: Tier.SHORT,
    FlowState.OTHER: Tier.SHORT,
    FlowState.ACK_SEEN: Tier.MEDIUM,
    FlowState.LOCAL_INITIATED: Tier.MEDIUM,
    FlowState.VERIFIED: Tier.VERIFIED,
}


@dataclass(frozen=True)
class Packet:
    """The header fields the flow table needs from one TCP segment."""

    src: Addr
    sport: int
    dst: Addr
    dport: int
    flags: int
    proto: int = 6  # TCP


FlowKey = tuple[int, Addr, int, Addr, int]


def flow_key(proto: int, a: Addr, aport: int, b: Addr, bport: int) -> FlowKey:
    """Direction-free key (ADR-0007): both directions of a connection map to one
    flow. Endpoints are sorted, so (A→B) and (B→A) give the same key; which side
    started it is stored in the record, not in the key."""
    ea, eb = (a.version, int(a), aport), (b.version, int(b), bport)
    if ea <= eb:
        return (proto, a, aport, b, bport)
    return (proto, b, bport, a, aport)


@dataclass
class Flow:
    initiator: Addr
    iport: int
    responder: Addr
    rport: int
    state: FlowState
    first_seen: float
    last_seen: float
    packets: int = 0
    rst_seen: bool = False

    @property
    def tier(self) -> Tier:
        return TIER_OF[self.state]


@dataclass
class SourceSummary:
    """Evidence about one remote initiator. Survives flow eviction."""

    addr: Addr
    first_seen: float
    last_seen: float
    ports: set[int] = field(default_factory=set)
    ports_saturated: bool = False
    flag_combos: Counter[int] = field(default_factory=Counter)
    flows_started: int = 0
    handshakes_verified: int = 0
    packets: int = 0

    @property
    def evidence(self) -> int:
        """How much this source has shown us; the eviction policy protects high values."""
        return len(self.ports)


@dataclass
class Counters:
    flow_evictions: Counter[str] = field(default_factory=Counter)  # by tier name
    flow_expirations: int = 0
    source_evictions: int = 0
    source_expirations: int = 0


class FlowTable:
    """Bounded flow table plus per-source evidence. Not thread-safe: one owner."""

    def __init__(
        self,
        config: FlowTableConfig,
        is_local: Callable[[Addr], bool],
        eviction_sample: int = SOURCE_EVICTION_SAMPLE,
    ) -> None:
        self.cfg = config
        self.is_local = is_local
        self.eviction_sample = eviction_sample
        # One LRU-ordered dict per tier: oldest first, so eviction and expiry
        # both pop from the front in O(1).
        self._tiers: dict[Tier, OrderedDict[FlowKey, Flow]] = {t: OrderedDict() for t in Tier}
        self._sources: OrderedDict[Addr, SourceSummary] = OrderedDict()
        self.counters = Counters()

    # ------------------------------------------------------------------ queries
    def __len__(self) -> int:
        return sum(len(t) for t in self._tiers.values())

    def get(self, pkt_or_key: Packet | FlowKey) -> Flow | None:
        key = self._key(pkt_or_key) if isinstance(pkt_or_key, Packet) else pkt_or_key
        for tier in self._tiers.values():
            if key in tier:
                return tier[key]
        return None

    def source(self, addr: Addr) -> SourceSummary | None:
        return self._sources.get(addr)

    def sources(self) -> list[SourceSummary]:
        return list(self._sources.values())

    # ------------------------------------------------------------------ updates
    def observe(self, pkt: Packet, now: float) -> Flow:
        """Account one packet. Returns the flow it belongs to (created if new)."""
        key = self._key(pkt)
        flow = self._pop(key)
        if flow is None:
            flow = self._new_flow(pkt, now)
        else:
            self._advance(flow, pkt)
        flow.packets += 1
        flow.last_seen = now
        self._insert(key, flow)

        # Unsolicited SYN-ACKs (OTHER) are replies, usually to our own outbound
        # connections before the kernel's ESTABLISHED event arrives, or
        # backscatter from someone spoofing us: not evidence of a scan.
        if (
            pkt.src == flow.initiator
            and flow.state is not FlowState.OTHER
            and not self.is_local(flow.initiator)
        ):
            self._update_source(pkt, flow, now)
        return flow

    def mark_local(self, peer: Addr, pport: int, local: Addr, lport: int, now: float) -> None:
        """We opened this connection (kernel SYN_SENT -> ESTABLISHED, ADR-0012).

        XDP sees only ingress, so the first packet we saw was the peer's
        SYN-ACK and the flow was recorded with the peer as initiator. Fix
        the direction so later packets from the peer are never probes.
        """
        key = flow_key(6, peer, pport, local, lport)
        flow = self._pop(key)
        if flow is None:
            flow = Flow(
                initiator=local,
                iport=lport,
                responder=peer,
                rport=pport,
                state=FlowState.LOCAL_INITIATED,
                first_seen=now,
                last_seen=now,
            )
        elif flow.state is not FlowState.VERIFIED:
            flow.initiator, flow.iport, flow.responder, flow.rport = local, lport, peer, pport
            flow.state = FlowState.LOCAL_INITIATED
        flow.last_seen = now
        self._insert(key, flow)

    def seed_existing(self, local: Addr, lport: int, peer: Addr, pport: int, now: float) -> None:
        """A connection that was already open when the sensor started (ADR-0022).

        Recorded as ours (LOCAL_INITIATED, initiator = this host) whichever
        side opened it: what matters is that the peer's packets on it are
        never probes. It earns the peer no verified identity: the sensor never
        saw that handshake, so it can't vouch for it.
        """
        key = flow_key(6, local, lport, peer, pport)
        self._pop(key)  # start-up: nothing to keep
        flow = Flow(
            initiator=local,
            iport=lport,
            responder=peer,
            rport=pport,
            state=FlowState.LOCAL_INITIATED,
            first_seen=now,
            last_seen=now,
        )
        self._insert(key, flow)

    def mark_verified(self, a: Addr, aport: int, b: Addr, bport: int, now: float) -> bool:
        """Called from the kernel tracepoint event (SYN_RECV → ESTABLISHED).

        Returns False if the flow was already evicted; the source is still
        credited, because the kernel's word is the proof, not our table.
        """
        key = flow_key(6, a, aport, b, bport)
        flow = self._pop(key)
        remote = None
        if flow is not None:
            if flow.state is not FlowState.VERIFIED:
                flow.state = FlowState.VERIFIED
                remote = flow.initiator
            flow.last_seen = now
            self._insert(key, flow)
        else:
            remote = a if not self.is_local(a) else b
        if remote is not None and not self.is_local(remote):
            summary = self._sources.get(remote)
            if summary is not None:
                summary.handshakes_verified += 1
        return flow is not None

    def expire(self, now: float) -> None:
        """Drop flows and sources idle past their timeouts."""
        timeouts = {
            Tier.SHORT: self.cfg.pre_handshake_timeout,
            Tier.MEDIUM: self.cfg.unverified_timeout,
            Tier.VERIFIED: self.cfg.verified_timeout,
        }
        for tier, flows in self._tiers.items():
            # Ordered by last_seen, so stop at the first one still alive.
            while flows:
                _, oldest = next(iter(flows.items()))
                if now - oldest.last_seen < timeouts[tier]:
                    break
                flows.popitem(last=False)
                self.counters.flow_expirations += 1
        while self._sources:
            _, oldest_src = next(iter(self._sources.items()))
            if now - oldest_src.last_seen < self.cfg.source_timeout:
                break
            self._sources.popitem(last=False)
            self.counters.source_expirations += 1

    # ------------------------------------------------------------------ internals
    @staticmethod
    def _key(pkt: Packet) -> FlowKey:
        return flow_key(pkt.proto, pkt.src, pkt.sport, pkt.dst, pkt.dport)

    def _pop(self, key: FlowKey) -> Flow | None:
        for tier in self._tiers.values():
            flow = tier.pop(key, None)
            if flow is not None:
                return flow
        return None

    def _insert(self, key: FlowKey, flow: Flow) -> None:
        while len(self) >= self.cfg.max_flows:
            self._evict_flow()
        self._tiers[flow.tier][key] = flow  # appended at the end = most recent

    def _evict_flow(self) -> None:
        for tier in Tier:  # SHORT first
            if self._tiers[tier]:
                self._tiers[tier].popitem(last=False)
                self.counters.flow_evictions[tier.name] += 1
                return

    def _new_flow(self, pkt: Packet, now: float) -> Flow:
        syn_only = pkt.flags & (SYN | ACK) == SYN
        if syn_only:
            state = FlowState.LOCAL_INITIATED if self.is_local(pkt.src) else FlowState.SYN_SEEN
        elif pkt.flags & SYN:  # SYN-ACK we never asked for
            state = FlowState.OTHER
        else:  # first packet has no SYN: FIN, NULL, Xmas, ACK probe or mid-stream
            state = FlowState.NO_HANDSHAKE
        return Flow(
            initiator=pkt.src,
            iport=pkt.sport,
            responder=pkt.dst,
            rport=pkt.dport,
            state=state,
            first_seen=now,
            last_seen=now,
            rst_seen=bool(pkt.flags & RST),
        )

    @staticmethod
    def _advance(flow: Flow, pkt: Packet) -> None:
        """Move the handshake forward. Never reaches VERIFIED (only mark_verified does)."""
        if pkt.flags & RST:
            flow.rst_seen = True
            return
        from_responder = pkt.src == flow.responder and pkt.sport == flow.rport
        if (
            flow.state is FlowState.SYN_SEEN
            and from_responder
            and pkt.flags & (SYN | ACK) == (SYN | ACK)
        ):
            flow.state = FlowState.HALF_OPEN
        elif (
            flow.state is FlowState.HALF_OPEN
            and not from_responder
            and pkt.flags & (SYN | ACK) == ACK
        ):
            flow.state = FlowState.ACK_SEEN

    def _update_source(self, pkt: Packet, flow: Flow, now: float) -> None:
        summary = self._sources.pop(pkt.src, None)
        if summary is None:
            while len(self._sources) >= self.cfg.max_sources:
                self._evict_source()
            summary = SourceSummary(addr=pkt.src, first_seen=now, last_seen=now)
        summary.last_seen = now
        summary.packets += 1
        summary.flag_combos[pkt.flags & 0x3F] += 1
        if flow.packets == 1:
            summary.flows_started += 1
        if pkt.dport not in summary.ports:
            if len(summary.ports) < MAX_PORTS_PER_SOURCE:
                summary.ports.add(pkt.dport)
            else:
                summary.ports_saturated = True
        self._sources[pkt.src] = summary  # re-insert at the end = most recent

    def _evict_source(self) -> None:
        # Among the N oldest, evict the one with the least evidence; ties go to
        # the oldest. N=1 would be plain LRU (see the eviction-attack test).
        victim: SourceSummary | None = None
        for i, summary in enumerate(self._sources.values()):
            if i >= self.eviction_sample:
                break
            if victim is None or summary.evidence < victim.evidence:
                victim = summary
        if victim is not None:
            del self._sources[victim.addr]
            self.counters.source_evictions += 1
