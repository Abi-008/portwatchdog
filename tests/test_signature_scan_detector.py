"""Signature detection: probe classification, thresholds, handshake withdrawal, bounds."""

import ipaddress

import pytest

from pwdog.config_manager import FlowTableConfig, SignatureConfig
from pwdog.flow_table import ACK, FIN, PSH, RST, SYN, URG, FlowTable, Packet
from pwdog.signature_scan_detector import ProbeType, SignatureScanDetector, classify

LOCAL = ipaddress.ip_address("10.10.10.10")
KALI = ipaddress.ip_address("10.10.10.20")
ECE, CWR = 0x40, 0x80


@pytest.mark.parametrize(
    "flags,kind",
    [
        (SYN, ProbeType.SYN),
        (SYN | ECE | CWR, ProbeType.SYN),  # ECN-setup SYN is still a SYN
        (0, ProbeType.NULL),
        (FIN, ProbeType.FIN),
        (FIN | PSH | URG, ProbeType.XMAS),
        (FIN | ACK, ProbeType.MAIMON),
        (ACK, ProbeType.ACK),
        (SYN | FIN, ProbeType.INVALID),
        (SYN | RST, ProbeType.INVALID),
        (FIN | SYN | RST | PSH | ACK | URG, ProbeType.INVALID),
        (SYN | ACK, None),
        (RST, None),
        (PSH | ACK, None),
    ],
)
def test_classify(flags: int, kind: ProbeType | None) -> None:
    assert classify(flags) is kind


def setup(**cfg: int):
    table = FlowTable(FlowTableConfig(), is_local=lambda a: a == LOCAL)
    det = SignatureScanDetector(SignatureConfig(**cfg))
    return table, det


def probe(table, det, dport, flags, ts, src=KALI, sport=40000, window=1024, ttl=44):
    pkt = Packet(src=src, sport=sport, dst=LOCAL, dport=dport, flags=flags)
    flow = table.observe(pkt, ts)
    return det.observe(pkt, flow, ts, ttl=ttl, window=window)


@pytest.mark.parametrize(
    "flags,name",
    [(SYN, "syn_scan"), (FIN, "fin_scan"), (0, "null_scan"), (FIN | PSH | URG, "xmas_scan"),
     (ACK, "ack_scan"), (FIN | ACK, "maimon_scan")],
)
def test_threshold_ports_raise_one_alert(flags: int, name: str) -> None:
    table, det = setup(port_threshold=10)
    alerts = [probe(table, det, port, flags, port * 0.01) for port in range(1, 20)]
    fired = [a for a in alerts if a]
    assert len(fired) == 1, "one alert per scan, not one per packet"
    a = fired[0]
    assert a.type == name and a.distinct_ports == 10 and a.src == KALI
    assert a.window_values == [1024] and a.ttl_values == [44]


def test_below_threshold_no_alert() -> None:
    table, det = setup(port_threshold=10)
    assert not any(probe(table, det, p, SYN, 0) for p in range(1, 10))


def test_invalid_flags_alert_on_first_packet() -> None:
    table, det = setup()
    a = probe(table, det, 80, SYN | FIN, 0)
    assert a and a.type == "invalid_flags"


def test_verified_handshakes_are_not_probes() -> None:
    """A client opening 12 real connections is not a SYN scan."""
    table, det = setup(port_threshold=10)
    alerts = []
    for port in range(8000, 8012):
        alerts.append(probe(table, det, port, SYN, 0, sport=port))
        det.handshake_verified(KALI, port)  # kernel says ESTABLISHED
    assert not any(alerts)


def test_window_slides_so_slow_probes_do_not_add_up_here() -> None:
    """Probes 10 s apart with a 60 s window never reach 10 ports: slow scans are
    Phase 3's job (behavioral), not the signature detector's."""
    table, det = setup(port_threshold=10, window_seconds=60)
    assert not any(probe(table, det, p, SYN, p * 10.0, sport=p) for p in range(1, 40))


def test_retransmissions_do_not_count_twice() -> None:
    table, det = setup(port_threshold=3)
    for _ in range(5):
        probe(table, det, 22, SYN, 0)  # same flow: only the first packet is classified
    assert not probe(table, det, 23, SYN, 0)


def test_second_packet_of_a_flow_is_never_classified() -> None:
    """A FIN that closes a real connection is not a FIN probe."""
    table, det = setup(port_threshold=2)
    for port in (80, 81):
        probe(table, det, port, SYN, 0, sport=port)
        det.handshake_verified(KALI, port)
        assert not probe(table, det, port, FIN, 1, sport=port)


def test_replies_to_our_outbound_connections_are_not_probes() -> None:
    """XDP sees only ingress: our connection's SYN-ACK and ACKs come from the server."""
    table, det = setup(port_threshold=2)
    server = ipaddress.ip_address("10.10.10.30")
    for lport in (50000, 50001, 50002):
        probe(table, det, lport, SYN | ACK, 0, src=server, sport=443)
        table.mark_local(server, 443, LOCAL, lport, 0)
        assert not probe(table, det, lport, ACK, 0.1, src=server, sport=443)
    assert table.source(server) is None  # and no evidence recorded against the server


def test_realert_after_doubling() -> None:
    table, det = setup(port_threshold=5, cooldown_seconds=300)
    fired = [probe(table, det, p, SYN, 0) for p in range(1, 21)]
    sizes = [a.distinct_ports for a in fired if a]
    assert sizes == [5, 10, 20]


def test_disabled_detector_is_silent() -> None:
    table = FlowTable(FlowTableConfig(), is_local=lambda a: a == LOCAL)
    det = SignatureScanDetector(SignatureConfig(enabled=False))
    assert not any(probe(table, det, p, SYN, 0) for p in range(100))


def test_tracked_sources_are_bounded() -> None:
    table, det = setup(max_sources=64)
    for i in range(1000):
        probe(table, det, 80, SYN, 0, src=ipaddress.ip_address(f"172.16.{i // 256}.{i % 256}"))
    assert len(det._tracks) == 64
