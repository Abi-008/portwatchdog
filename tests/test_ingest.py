"""Parsing loader output strictly: it carries attacker-controlled packet fields."""

import json

import pytest

from pwdog.ingest import ControlEvent, IngestError, PacketEvent, VerifiedEvent, parse_line
from pwdog.sensor import flag_string

PACKET = {"kind": "packet", "ts_ns": 1_500_000_000, "src": "10.10.10.20", "dst": "10.10.10.10",
          "sport": 40000, "dport": 22, "flags": 2, "ttl": 64, "ip_id": 1, "window": 1024,
          "frag": 0, "ip_len": 40, "ifindex": 3}


def test_packet_line_becomes_typed_event() -> None:
    ev = parse_line(json.dumps(PACKET))
    assert isinstance(ev, PacketEvent)
    assert ev.ts == 1.5 and ev.packet.dport == 22 and str(ev.packet.src) == "10.10.10.20"


def test_verified_and_control_lines() -> None:
    v = parse_line('{"kind":"verified","ts_ns":1,"src":"::1","dst":"::2","sport":5,"dport":6}')
    assert isinstance(v, VerifiedEvent) and v.src.version == 6
    c = parse_line('{"kind":"ready","iface":"ens160","mode":"native"}')
    assert isinstance(c, ControlEvent) and c.data["mode"] == "native"


@pytest.mark.parametrize(
    "field,value",
    [("sport", 70000), ("flags", 256), ("ttl", -1), ("dport", True), ("src", "10.0.0.999"),
     ("dst", 5), ("ts_ns", "1")],
)
def test_out_of_range_or_wrong_type_is_rejected(field: str, value: object) -> None:
    with pytest.raises(IngestError):
        parse_line(json.dumps({**PACKET, field: value}))


@pytest.mark.parametrize("line", ["", "not json", "[]", '{"kind":"evil"}', "x" * 5000])
def test_garbage_is_rejected(line: str) -> None:
    with pytest.raises(IngestError):
        parse_line(line)


@pytest.mark.parametrize(
    "flags,text", [(0x02, "S"), (0x12, "SA"), (0x00, ""), (0x29, "FPU"), (0x01, "F"), (0xC2, "S+")]
)
def test_flag_string(flags: int, text: str) -> None:
    assert flag_string(flags) == text
