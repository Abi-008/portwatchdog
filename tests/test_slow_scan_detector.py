"""Slow-scan detection: long memory, burst exclusion, fast-alert suppression, bounds."""

import ipaddress

from pwdog.config_manager import FlowTableConfig, SlowScanConfig
from pwdog.flow_table import ACK, FIN, SYN, FlowTable, Packet
from pwdog.slow_scan_detector import MAX_PORTS, SlowScanDetector, gap_stats

LOCAL = ipaddress.ip_address("10.10.10.10")
KALI = ipaddress.ip_address("10.10.10.20")


def setup(**cfg: int):
    table = FlowTable(FlowTableConfig(), is_local=lambda a: a == LOCAL)
    return table, SlowScanDetector(SlowScanConfig(**cfg), fast_window=60)


def probe(table, det, dport, ts, flags=SYN, src=KALI, sport=40000):
    pkt = Packet(src=src, sport=sport, dst=LOCAL, dport=dport, flags=flags)
    return det.observe(pkt, table.observe(pkt, ts), ts, ttl=50)


def test_nmap_t1_paced_scan_alerts_at_threshold() -> None:
    table, det = setup()
    alerts = [probe(table, det, port, 15.0 * i) for i, port in enumerate(range(1, 13))]
    fired = [a for a in alerts if a]
    assert len(fired) == 1 and alerts[7] is fired[0]  # the 8th distinct port
    a = fired[0].as_dict()
    assert a["type"] == "slow_scan" and a["distinct_ports"] == 8
    assert a["mean_gap"] == 15.0 and a["gap_cv"] == 0.0  # a timer, not a person
    assert a["probe_types"] == ["syn_scan"] and a["duration"] == 105.0


def test_burst_inside_fast_window_is_not_a_slow_scan() -> None:
    table, det = setup()
    assert all(probe(table, det, p, p * 0.01) is None for p in range(1, 30))


def test_source_already_caught_by_fast_detector_is_suppressed() -> None:
    table, det = setup()
    det.fast_alerted(KALI, 0.0)
    assert all(probe(table, det, p, 20.0 * p) is None for p in range(1, 20))
    # an hour after the fast alert, a fresh slow survey counts again
    later = [probe(table, det, p, 4000 + 20.0 * p) for p in range(100, 110)]
    assert any(later)


def test_ports_older_than_window_are_forgotten() -> None:
    table, det = setup(window_seconds=600)
    for i, p in enumerate(range(1, 8)):  # 7 ports, then a long pause
        assert probe(table, det, p, 100.0 * i) is None
    assert probe(table, det, 50, 2000.0) is None  # the 7 old ports have aged out


def test_mixed_probe_types_count_as_one_survey() -> None:
    table, det = setup()
    kinds = [SYN, FIN, ACK, FIN | ACK, 0, SYN, FIN, ACK]
    alerts = [probe(table, det, 10 + i, 30.0 * i, flags=f) for i, f in enumerate(kinds)]
    assert alerts[-1] is not None
    assert set(alerts[-1].extra["probe_types"]) >= {"syn_scan", "fin_scan", "ack_scan"}


def test_verified_handshake_withdraws_the_port() -> None:
    table, det = setup()
    for i in range(7):
        probe(table, det, 100 + i, 30.0 * i)
    det.handshake_verified(KALI, 106)  # that one was a real client connection
    assert probe(table, det, 107, 300.0) is None  # only 7 unanswered ports
    assert probe(table, det, 108, 330.0) is not None


def test_one_alert_per_cooldown_even_when_scan_grows() -> None:
    table, det = setup(cooldown_seconds=600)
    fired = [a for i in range(100) if (a := probe(table, det, 1 + i, 15.0 * i))]
    # first at the 8th port (t=105), then only once 600 s have passed (t=705)
    assert [round(a.ts) for a in fired] == [105, 705, 1305]


def test_bounded_sources_and_ports() -> None:
    table, det = setup(max_sources=64)
    for n in range(200):
        probe(table, det, 80, float(n), src=ipaddress.ip_address(f"10.0.{n // 250}.{n % 250}"))
    assert len(det) == 64
    table, det = setup(port_threshold=65535)
    for p in range(1, 2000):
        probe(table, det, p, p * 2.0)
    assert len(next(iter(det._ledgers.values())).ports) <= MAX_PORTS


def test_gap_stats() -> None:
    assert gap_stats([0, 10]) is None  # one gap is not a pattern
    mean, cv = gap_stats([0, 10, 20, 30])
    assert (mean, cv) == (10.0, 0.0)
    assert gap_stats([0, 1, 30, 31])[1] > 1.0  # bursty, human-like


def test_expire_forgets_quiet_sources() -> None:
    table, det = setup()
    probe(table, det, 1, 0.0)
    det.expire(10.0)
    assert len(det) == 1
    det.expire(4000.0)
    assert len(det) == 0


def test_disabled_does_nothing() -> None:
    table, det = setup()
    det = SlowScanDetector(SlowScanConfig(enabled=False))
    assert all(probe(table, det, p, 15.0 * p) is None for p in range(20))
