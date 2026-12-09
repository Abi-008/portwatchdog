"""Phase 11 (ADR-0022): connections open before the sensor started are never probes."""

from __future__ import annotations

import ipaddress
import struct
import sys
from pathlib import Path

from pwdog.config_manager import FlowTableConfig
from pwdog.flow_table import ACK, FIN, FlowTable, Packet
from pwdog.signature_scan_detector import probe_type
from pwdog.sockets import existing_connections, parse

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"


def hex4(ip: str, port: int) -> str:
    """How the kernel prints an IPv4 address: the raw bytes as one host-order word."""
    raw = ipaddress.IPv4Address(ip).packed
    return f"{struct.unpack('=I', raw)[0]:08X}:{port:04X}"


def hex6(ip: str, port: int) -> str:
    raw = ipaddress.IPv6Address(ip).packed
    return "".join(f"{w:08X}" for w in struct.unpack("=4I", raw)) + f":{port:04X}"


def line(local: str, remote: str, state: int) -> str:
    return f"   0: {local} {remote} {state:02X} 00000000:00000000 00:00000000 00000000  1000\n"


def test_parses_open_ipv4_connections_and_skips_listeners_and_handshakes() -> None:
    text = HEADER + "".join([
        line(hex4("10.10.10.10", 22), hex4("10.10.10.20", 51000), 0x01),  # established
        line(hex4("10.10.10.10", 41000), hex4("93.184.216.34", 443), 0x08),  # close_wait
        line(hex4("0.0.0.0", 8080), hex4("0.0.0.0", 0), 0x0A),  # listen: skipped  # noqa: S104
        line(hex4("10.10.10.10", 41001), hex4("1.1.1.1", 443), 0x02),  # syn_sent: skipped
        "garbage line\n",
    ])  # fmt: skip
    got = list(parse(text))
    assert got == [
        (ipaddress.ip_address("10.10.10.10"), 22, ipaddress.ip_address("10.10.10.20"), 51000),
        (ipaddress.ip_address("10.10.10.10"), 41000, ipaddress.ip_address("93.184.216.34"), 443),
    ]


def test_parses_ipv6_and_unwraps_ipv4_mapped() -> None:
    text = HEADER + "".join([
        line(hex6("2001:db8::10", 443), hex6("2001:db8::20", 50000), 0x01),
        line(hex6("::ffff:10.10.10.10", 8080), hex6("::ffff:10.10.10.20", 40000), 0x06),
    ])  # fmt: skip
    (v6, mapped) = list(parse(text))
    assert v6[0] == ipaddress.ip_address("2001:db8::10") and v6[1] == 443
    assert mapped[0] == ipaddress.ip_address("10.10.10.10")
    assert mapped[2] == ipaddress.ip_address("10.10.10.20") and mapped[3] == 40000


def test_missing_proc_files_are_not_fatal(tmp_path: Path) -> None:
    assert existing_connections((tmp_path / "nope",)) == []


def test_reads_this_machines_real_table() -> None:
    import socket

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    cli = socket.create_connection(srv.getsockname())
    acc, _ = srv.accept()
    try:
        port = srv.getsockname()[1]
        conns = existing_connections()
        assert any(lport == port for _, lport, _, _ in conns), sys.platform
    finally:
        for s in (cli, acc, srv):
            s.close()


def test_a_seeded_connection_never_yields_probes() -> None:
    """The restart case: the peer's next packets are FIN+ACK or a bare ACK."""
    local = ipaddress.ip_address("10.10.10.10")
    peer = ipaddress.ip_address("10.10.10.20")
    table = FlowTable(FlowTableConfig(), is_local=lambda a: a == local)
    for i in range(12):
        table.seed_existing(local, 40000 + i, peer, 443, 0.0)
    for i in range(12):
        pkt = Packet(proto=6, src=peer, dst=local, sport=443, dport=40000 + i,
                     flags=FIN | ACK if i % 2 else ACK)  # fmt: skip
        flow = table.observe(pkt, 1.0)
        assert probe_type(pkt, flow) is None
    # Without the seed the same packets are 12 probes: the bug this fixes.
    fresh = FlowTable(FlowTableConfig(), is_local=lambda a: a == local)
    probes = 0
    for i in range(12):
        pkt = Packet(proto=6, src=peer, dst=local, sport=443, dport=40000 + i,
                     flags=FIN | ACK)  # fmt: skip
        probes += probe_type(pkt, fresh.observe(pkt, 1.0)) is not None
    assert probes == 12
