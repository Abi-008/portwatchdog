"""UDP scan detection (ADR-0024): ingest parsing, config, the detector's rules."""

import ipaddress
import json

import pytest

from pwdog.config_manager import ConfigError, UdpConfig, parse_config
from pwdog.ingest import IngestError, UdpEvent, UnreachEvent, parse_line
from pwdog.udp_scan_detector import (
    MAX_PORTS,
    UDP_SCAN,
    UDP_SLOW_SCAN,
    UDP_TRACEROUTE,
    UdpScanDetector,
)

A = ipaddress.ip_address("10.10.10.20")
B = ipaddress.ip_address("10.10.10.21")
UDP = {"kind": "udp", "ts_ns": 2_000_000_000, "src": "10.10.10.20", "dst": "10.10.10.10",
       "sport": 55555, "dport": 2001, "ttl": 44, "ip_id": 9, "len": 0, "ip_len": 28,
       "ifindex": 3}  # fmt: skip
UNREACH = {"kind": "unreach", "ts_ns": 3_000_000_000, "src": "10.10.10.20",
           "dst": "10.10.10.10", "sport": 55555, "dport": 2001, "proto": 17}  # fmt: skip


# ------------------------------------------------------------------ ingest


def test_udp_and_unreach_lines_become_typed_events() -> None:
    u = parse_line(json.dumps(UDP))
    assert isinstance(u, UdpEvent)
    assert (u.ts, u.src, u.dport, u.length, u.ttl) == (2.0, A, 2001, 0, 44)
    r = parse_line(json.dumps(UNREACH))
    assert isinstance(r, UnreachEvent) and r.src == A and r.dport == 2001 and r.ts == 3.0


@pytest.mark.parametrize(
    "line",
    [UDP | {"dport": 70000}, UDP | {"len": -1}, UDP | {"src": "nope"}, UNREACH | {"proto": 6},
     UNREACH | {"dport": True}],
)  # fmt: skip
def test_out_of_range_udp_fields_are_rejected(line: dict[str, object]) -> None:
    with pytest.raises(IngestError):
        parse_line(json.dumps(line))


# ------------------------------------------------------------------ config


def test_udp_config_defaults_and_validation() -> None:
    cfg = parse_config(json.dumps({"version": 1, "interface": "ens160"}))
    assert cfg.detection.udp == UdpConfig()
    with pytest.raises(ConfigError) as exc:
        parse_config(json.dumps({"version": 1, "interface": "ens160", "detection": {
            "udp": {"port_threshold": 1, "colour": "red"}}}))  # fmt: skip
    text = " ".join(exc.value.problems)
    assert "detection.udp.port_threshold" in text and "detection.udp.colour" in text


def test_slow_window_must_be_longer_than_fast_window() -> None:
    with pytest.raises(ConfigError) as exc:
        parse_config(json.dumps({"version": 1, "interface": "ens160", "detection": {
            "udp": {"window_seconds": 600, "slow_window_seconds": 600}}}))  # fmt: skip
    assert "slow_window_seconds" in exc.value.problems[0]


# ------------------------------------------------------------------ detector


def det(**kw: int) -> UdpScanDetector:
    return UdpScanDetector(UdpConfig(**kw))


def test_ten_ports_in_a_minute_is_a_udp_scan() -> None:
    d = det()
    alerts = [d.datagram(A, 2000 + i, 100.0 + i * 0.1, 50, 0) for i in range(10)]
    assert alerts[:9] == [None] * 9
    a = alerts[9]
    assert a is not None and a.type == UDP_SCAN and a.distinct_ports == 10
    assert a.extra["source_verifiable"] is False and a.extra["empty_datagrams"] == 10
    assert a.extra["protocol"] == "udp" and a.sample_ports[0] == 2000


def test_nine_ports_stay_silent_and_repeats_do_not_count() -> None:
    d = det()
    assert all(d.datagram(A, 2000 + i, 100.0 + i, 50, 12) is None for i in range(9))
    # a client retrying the same port many times is still one port
    assert all(d.datagram(A, 2000, 110.0 + i, 50, 12) is None for i in range(50))


def test_unreachables_count_as_ports_and_are_reported_as_closed() -> None:
    d = det()
    for i in range(5):
        assert d.datagram(A, 3000 + i, 10.0 + i, 64, 0) is None
    for i in range(4):  # the kernel confirmed some of them closed, plus new ones
        assert d.unreachable(A, 3000 + i, 10.5 + i) is None
    assert d.unreachable(A, 4000, 15.0) is None
    for i in range(4):
        last = d.unreachable(A, 4001 + i, 16.0 + i)
    assert last is not None and last.type == UDP_SCAN and last.distinct_ports == 10
    assert last.extra["closed_ports"] == 9 and last.extra["closed_sample"][0] == 3000


def test_ports_outside_the_fast_window_are_forgotten_by_the_fast_rule() -> None:
    d = det()
    for i in range(9):
        d.datagram(A, 2000 + i, float(i), 64, 0)
    # 192 s later only 1 port is in the fast window; the hour-long ledger
    # still has all 10, spread over 200 s: that is the slow rule's case.
    a = d.datagram(A, 2100, 200.0, 64, 0)
    assert a is not None and a.type == UDP_SLOW_SCAN and a.distinct_ports == 10


def test_sources_are_counted_separately() -> None:
    d = det()
    for i in range(9):
        assert d.datagram(A, 2000 + i, 1.0, 64, 0) is None
        assert d.datagram(B, 2000 + i, 1.0, 64, 0) is None


def test_realerts_only_when_doubled_or_cooled_down() -> None:
    d = det()
    got = [d.datagram(A, 2000 + i, 1.0 + i * 0.01, 64, 0) for i in range(30)]
    fired = [a.distinct_ports for a in got if a is not None]
    assert fired == [10, 20]
    for i in range(30, 40):  # fast window passed and the cooldown too
        d.datagram(A, 5000 + i, 400.0 + i * 0.01, 64, 0)
    assert d.datagram(A, 6000, 400.5, 64, 0) is None  # already re-alerted at 400.x


def test_traceroute_ports_are_labelled_low_not_scan() -> None:
    d = det()
    alerts = [d.datagram(A, 33434 + i, 1.0 + i * 0.05, 1 + i // 3, 32) for i in range(12)]
    a = next(x for x in alerts if x is not None)
    assert a.type == UDP_TRACEROUTE


def test_sneaky_timed_scan_is_a_slow_scan() -> None:
    d = det()
    alerts = [d.datagram(A, 2001 + i, 15.0 * i, 64, 0) for i in range(12)]
    fired = [a for a in alerts if a is not None]
    assert len(fired) == 1 and fired[0].type == UDP_SLOW_SCAN
    assert fired[0].distinct_ports == 8  # the 8th port, 105 s in
    assert "never fast enough" in fired[0].reason


def test_no_slow_alert_for_a_source_the_fast_rule_caught() -> None:
    d = det()
    assert any(d.datagram(A, 2000 + i, 1.0 + i * 0.1, 64, 0) for i in range(10))
    assert all(d.datagram(A, 3000 + i, 200.0 + 15 * i, 64, 0) is None for i in range(10))


def test_disabled_detector_ignores_everything() -> None:
    d = det(port_threshold=2)
    d.cfg = UdpConfig(enabled=False)
    assert all(d.datagram(A, 2000 + i, 1.0, 64, 0) is None for i in range(20))
    assert d.unreachable(A, 1, 1.0) is None and len(d) == 0


def test_memory_is_bounded() -> None:
    d = det(max_sources=64, port_threshold=65535)
    for i in range(200):
        d.datagram(ipaddress.ip_address(f"10.0.{i}.1"), 1, 1.0, 64, 0)
    assert len(d) == 64
    for p in range(1, 3000):
        d.datagram(A, p, 2.0, 64, 0)
    track = d._tracks[A]
    assert len(track.fast) <= MAX_PORTS and len(track.slow) <= MAX_PORTS


def test_expire_forgets_quiet_sources() -> None:
    d = det()
    d.datagram(A, 1, 1.0, 64, 0)
    d.datagram(B, 1, 3000.0, 64, 0)
    d.expire(4000.0)
    assert A not in d._tracks and B in d._tracks
