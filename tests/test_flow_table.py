"""Flow table: handshake states, tiered eviction, eviction-resistant evidence."""

import ipaddress

import pytest

import pwdog.flow_table as ft
from pwdog.config_manager import FlowTableConfig
from pwdog.flow_table import ACK, FIN, PSH, RST, SYN, URG, FlowState, FlowTable, Packet, flow_key

LOCAL = ipaddress.ip_address("10.10.10.10")
ATTACKER = ipaddress.ip_address("10.10.10.20")


def ip(i: int) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(int(ipaddress.ip_address("172.16.0.0")) + i)


def make(max_flows: int = 1000, max_sources: int = 1000, sample: int = ft.SOURCE_EVICTION_SAMPLE):
    cfg = FlowTableConfig(max_flows=max_flows, max_sources=max_sources)
    return FlowTable(cfg, is_local=lambda a: a == LOCAL, eviction_sample=sample)


def inbound(src, sport, dport, flags) -> Packet:
    return Packet(src=src, sport=sport, dst=LOCAL, dport=dport, flags=flags)


def outbound(dst, dport, sport, flags) -> Packet:
    return Packet(src=LOCAL, sport=sport, dst=dst, dport=dport, flags=flags)


def test_key_is_direction_free() -> None:
    a = flow_key(6, ATTACKER, 40000, LOCAL, 22)
    b = flow_key(6, LOCAL, 22, ATTACKER, 40000)
    assert a == b


def test_full_handshake_reaches_ack_seen_but_not_verified() -> None:
    t = make()
    t.observe(inbound(ATTACKER, 40000, 22, SYN), 0)
    assert t.observe(outbound(ATTACKER, 40000, 22, SYN | ACK), 0.001).state is FlowState.HALF_OPEN
    flow = t.observe(inbound(ATTACKER, 40000, 22, ACK), 0.002)
    # A final ACK on the wire is not proof: only the kernel tracepoint verifies.
    assert flow.state is FlowState.ACK_SEEN
    assert flow.initiator == ATTACKER


def test_mark_verified_promotes_flow_and_credits_source() -> None:
    t = make()
    t.observe(inbound(ATTACKER, 40000, 22, SYN), 0)
    assert t.mark_verified(LOCAL, 22, ATTACKER, 40000, 0.01)
    assert t.get(flow_key(6, ATTACKER, 40000, LOCAL, 22)).state is FlowState.VERIFIED
    assert t.source(ATTACKER).handshakes_verified == 1
    # A duplicate event does not double-count.
    t.mark_verified(LOCAL, 22, ATTACKER, 40000, 0.02)
    assert t.source(ATTACKER).handshakes_verified == 1


def test_mark_verified_after_eviction_still_credits_source() -> None:
    t = make(max_flows=64)
    t.observe(inbound(ATTACKER, 40000, 22, SYN), 0)
    for i in range(64):  # push the flow out
        t.observe(inbound(ip(i), 1000, 80, SYN), 1)
    assert not t.mark_verified(ATTACKER, 40000, LOCAL, 22, 2)
    assert t.source(ATTACKER).handshakes_verified == 1


@pytest.mark.parametrize(
    "flags",
    [0, FIN, FIN | PSH | URG, ACK],  # NULL, FIN, Xmas, ACK scans
)
def test_probes_without_syn_are_no_handshake(flags: int) -> None:
    t = make()
    assert t.observe(inbound(ATTACKER, 40000, 80, flags), 0).state is FlowState.NO_HANDSHAKE


def test_unsolicited_synack_is_other() -> None:
    t = make()
    assert t.observe(inbound(ATTACKER, 80, 40000, SYN | ACK), 0).state is FlowState.OTHER


def test_outbound_connection_is_local_initiated_and_builds_no_evidence() -> None:
    t = make()
    flow = t.observe(outbound(ATTACKER, 443, 50000, SYN), 0)
    assert flow.state is FlowState.LOCAL_INITIATED
    t.observe(inbound(ATTACKER, 443, 50000, SYN | ACK), 0.01)  # their reply
    assert t.source(ATTACKER) is None  # we started it; they aren't scanning us


def test_rst_is_recorded() -> None:
    t = make()
    t.observe(inbound(ATTACKER, 40000, 23, SYN), 0)
    flow = t.observe(outbound(ATTACKER, 40000, 23, RST | ACK), 0.001)  # closed port
    assert flow.rst_seen and flow.state is FlowState.SYN_SEEN


def test_source_summary_counts_distinct_ports_and_flag_combos() -> None:
    t = make()
    for port in range(1, 101):
        t.observe(inbound(ATTACKER, 40000, port, SYN), port / 100)
    t.observe(inbound(ATTACKER, 40001, 80, FIN | PSH | URG), 2)
    s = t.source(ATTACKER)
    assert s.evidence == 100
    assert s.flag_combos[SYN] == 100 and s.flag_combos[FIN | PSH | URG] == 1
    assert s.flows_started == 101


def test_spoofed_syn_flood_cannot_evict_verified_flows() -> None:
    """Tiers: a SYN flood evicts only SHORT flows, never a verified session."""
    t = make(max_flows=64)
    t.observe(inbound(ATTACKER, 40000, 22, SYN), 0)
    t.mark_verified(ATTACKER, 40000, LOCAL, 22, 0)
    for i in range(10_000):
        t.observe(inbound(ip(i), 1024 + i % 50000, 80, SYN), 1)
    assert t.get(flow_key(6, ATTACKER, 40000, LOCAL, 22)).state is FlowState.VERIFIED
    assert len(t) == 64
    assert t.counters.flow_evictions["SHORT"] > 0
    assert t.counters.flow_evictions["VERIFIED"] == 0


def _eviction_attack(sample: int) -> FlowTable:
    """A real scanner touches 500 ports, then sprays one packet each from
    thousands of spoofed sources to flush its own summary out of the table."""
    t = make(max_sources=64, sample=sample)
    for port in range(1, 501):
        t.observe(inbound(ATTACKER, 40000, port, SYN), 0)
    for i in range(5_000):
        t.observe(inbound(ip(i), 1000, 80, SYN), 1 + i / 1000)
    return t


def test_scanner_evidence_survives_source_eviction_attack() -> None:
    t = _eviction_attack(sample=ft.SOURCE_EVICTION_SAMPLE)
    assert t.source(ATTACKER) is not None and t.source(ATTACKER).evidence == 500
    assert t.counters.source_evictions > 0


def test_plain_lru_would_lose_the_scanner() -> None:
    """Break-it proof: with a sample of 1 (pure LRU) the attack works.
    This is why SOURCE_EVICTION_SAMPLE exists."""
    assert _eviction_attack(sample=1).source(ATTACKER) is None


def test_expire_uses_per_tier_timeouts() -> None:
    t = make()
    t.observe(inbound(ATTACKER, 1, 22, SYN), 0)  # SHORT, 30 s
    t.observe(inbound(ATTACKER, 2, 22, SYN), 0)
    t.mark_verified(ATTACKER, 2, LOCAL, 22, 0)  # VERIFIED, 600 s
    t.expire(now=31)
    assert t.get(flow_key(6, ATTACKER, 1, LOCAL, 22)) is None
    assert t.get(flow_key(6, ATTACKER, 2, LOCAL, 22)) is not None
    t.expire(now=601)
    assert len(t) == 0
    assert t.source(ATTACKER) is not None  # sources live 3600 s
    t.expire(now=3601)
    assert t.source(ATTACKER) is None


def test_slow_scan_accumulates_across_flow_expiry() -> None:
    """One probe every 60 s (nmap -T1 style): every flow expires, evidence stays."""
    t = make()
    for n in range(30):
        now = n * 60.0
        t.expire(now)
        t.observe(inbound(ATTACKER, 40000 + n, 1000 + n, SYN), now)
    assert len(t) == 1  # only the latest flow is still alive
    assert t.source(ATTACKER).evidence == 30


def test_ports_per_source_are_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ft, "MAX_PORTS_PER_SOURCE", 10)
    t = make()
    for port in range(20):
        t.observe(inbound(ATTACKER, 40000, port, SYN), 0)
    s = t.source(ATTACKER)
    assert s.evidence == 10 and s.ports_saturated
