"""Parsing loader output strictly: it carries attacker-controlled packet fields."""

import json

import pytest

from pwdog.ingest import (
    ControlEvent,
    FragmentEvent,
    IngestError,
    PacketEvent,
    PayloadEvent,
    VerifiedEvent,
    parse_line,
)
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


def test_fragment_line_becomes_typed_event() -> None:
    line = ('{"kind":"fragment","ts_ns":2000000000,"src":"10.10.10.20","dst":"10.10.10.10",'
            '"id":7777,"offset":8,"len":8,"mf":1,"proto":6,"ttl":44,"data":"0102030405060708"}')
    ev = parse_line(line)
    assert isinstance(ev, FragmentEvent)
    got = (ev.ts, ev.frag_id, ev.offset, ev.length, ev.more, ev.proto)
    assert got == (2.0, 7777, 8, 8, True, 6)
    assert ev.data == bytes(range(1, 9))


@pytest.mark.parametrize("data", ["0", "ZZ", "AB", "00" * 25, 5])
def test_fragment_data_must_be_short_lowercase_hex(data: object) -> None:
    obj = {"kind": "fragment", "ts_ns": 1, "src": "10.10.10.20", "dst": "10.10.10.10", "id": 1,
           "offset": 0, "len": 8, "mf": 0, "proto": 6, "ttl": 1, "data": data}
    with pytest.raises(IngestError):
        parse_line(json.dumps(obj))


def test_payload_line_becomes_typed_event() -> None:
    line = ('{"kind":"payload","ts_ns":3000000000,"src":"10.10.10.20","dst":"10.10.10.10",'
            '"proto":17,"sport":5353,"dport":53,"ttl":64,"len":2,"seq":0,"data":"abcd"}')
    ev = parse_line(line)
    assert isinstance(ev, PayloadEvent) and ev.data == b"\xab\xcd" and ev.dport == 53


@pytest.mark.parametrize("change", [{"proto": 1}, {"data": "ab" * 513}, {"data": "XY"}])
def test_bad_payload_rejected(change: dict) -> None:
    obj = {"kind": "payload", "ts_ns": 1, "src": "10.10.10.20", "dst": "10.10.10.10",
           "proto": 6, "sport": 1, "dport": 80, "ttl": 1, "len": 1, "seq": 0, "data": "00"}
    with pytest.raises(IngestError):
        parse_line(json.dumps(obj | change))
