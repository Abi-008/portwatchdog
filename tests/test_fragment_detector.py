"""Fragment evasion: tiny first fragments, overlaps, header rebuild, bounds."""

import ipaddress
import struct

from pwdog.config_manager import FragmentConfig
from pwdog.flow_table import SYN
from pwdog.fragment_detector import (
    OVERLAP,
    TINY,
    FragmentDetector,
    FragmentReassembler,
)
from pwdog.ingest import FragmentEvent

KALI = ipaddress.ip_address("10.10.10.20")
LOCAL = ipaddress.ip_address("10.10.10.10")


def tcp(dport: int, flags: int = SYN, window: int = 1024) -> bytes:
    return struct.pack("!HHIIBBHHH", 40000, dport, 1, 0, 5 << 4, flags, window, 0, 0)


def piece(data: bytes, offset: int, more: bool, ident: int = 1, ts: float = 0.0,
          proto: int = 6, length: int | None = None, src=KALI) -> FragmentEvent:
    return FragmentEvent(ts=ts, src=src, dst=LOCAL, frag_id=ident, offset=offset,
                         length=len(data) if length is None else length, more=more,
                         proto=proto, ttl=44, data=data[:24])


def nmap_f(dport: int, ident: int, ts: float = 0.0) -> list[FragmentEvent]:
    h = tcp(dport)
    return [piece(h[o:o + 8], o, o + 8 < 20, ident, ts) for o in range(0, 20, 8)]


def test_tiny_first_fragment_is_flagged_and_probe_rebuilt() -> None:
    r = FragmentReassembler(FragmentConfig())
    a, b, c = (r.observe(p) for p in nmap_f(22, 1))
    assert a.findings == (TINY,) and a.probe is None and a.dport == 22
    assert b.findings == () and b.probe is not None  # flags are in byte 13: piece 2
    assert (b.probe.dport, b.probe.sport, b.probe.flags) == (22, 40000, SYN)
    assert b.window == 1024
    assert c.probe is None  # rebuilt once per datagram


def test_ordinary_fragmentation_is_silent() -> None:
    """A 3000-byte datagram split at a 1500 MTU: big first piece, no overlap."""
    r = FragmentReassembler(FragmentConfig())
    h = tcp(443, flags=0x18)
    first = r.observe(piece(h + b"x" * 4, 0, True, 5, length=1480))
    second = r.observe(piece(b"y" * 24, 1480, False, 5, length=1520))
    assert first.findings == () and second.findings == ()
    assert first.probe is not None and first.probe.flags == 0x18


def test_overlap_is_flagged_once_and_first_copy_wins() -> None:
    r = FragmentReassembler(FragmentConfig())
    # Piece 1 holds bytes 0..7 and 16..23 is missing; piece 2 claims 4..19,
    # overlapping piece 1's ports with different values.
    first = r.observe(piece(tcp(80)[:8], 0, True, 9))
    forged = tcp(22)
    res = r.observe(piece(forged[4:20], 4, False, 9))
    assert res.findings == (OVERLAP,)
    assert first.dport == 80 and res.probe is not None
    assert res.probe.dport == 80  # the bytes that arrived first are kept
    assert len(r) == 0  # bytes 0..19 covered and MF=0 seen: complete, retired


def test_identical_retransmitted_piece_is_not_an_overlap() -> None:
    r = FragmentReassembler(FragmentConfig())
    p = piece(b"a" * 16, 0, True, 3, proto=17)
    r.observe(p)
    assert r.observe(p).findings == ()
    changed = piece(b"b" * 16, 0, True, 3, proto=17)
    assert r.observe(changed).findings == (OVERLAP,)


def test_complete_datagram_is_retired_so_its_id_can_be_reused() -> None:
    """nmap -f reuses IP IDs across probes (289 of 6000 in the lab run).

    Once a datagram is complete the target frees it, so a later probe with
    the same ID is a new datagram, not an overlap, and is rebuilt on its own.
    """
    r = FragmentReassembler(FragmentConfig())
    for p in nmap_f(556, 24635):
        r.observe(p)
    assert len(r) == 0  # complete: retired like the kernel's reassembly queue
    results = [r.observe(p) for p in nmap_f(3184, 24635)]
    assert all(OVERLAP not in res.findings for res in results)
    assert results[0].findings == (TINY,)  # the new probe's own tiny piece
    assert results[1].probe is not None and results[1].probe.dport == 3184


def test_id_reuse_before_completion_is_still_an_overlap() -> None:
    """Without its last piece the datagram is still open on the target, so a
    second copy of its bytes is an overlap whatever the sender meant."""
    r = FragmentReassembler(FragmentConfig())
    first, second, _last = nmap_f(556, 7)
    r.observe(first)
    r.observe(second)
    assert len(r) == 1
    res = r.observe(nmap_f(3184, 7)[0])
    assert res.findings == (OVERLAP,)
    again = r.observe(nmap_f(3184, 7)[1])
    assert again.findings == ()  # one finding per datagram


def test_datagrams_are_keyed_by_source_and_id() -> None:
    r = FragmentReassembler(FragmentConfig())
    r.observe(piece(b"a" * 16, 0, True, 1, proto=17))
    other = ipaddress.ip_address("10.10.10.30")
    assert r.observe(piece(b"a" * 16, 8, False, 1, proto=17, src=other)).findings == ()
    assert r.observe(piece(b"a" * 16, 8, False, 2, proto=17)).findings == ()


def test_tiny_rule_is_tcp_only() -> None:
    r = FragmentReassembler(FragmentConfig())
    assert r.observe(piece(b"u" * 8, 0, True, 4, proto=17)).findings == ()


def test_bounded_and_expiring() -> None:
    r = FragmentReassembler(FragmentConfig(max_datagrams=64, timeout_seconds=30))
    for i in range(100):
        r.observe(piece(b"q" * 8, 0, True, i, ts=float(i), proto=17))
    assert len(r) == 64 and r.evicted == 36
    r.expire(129.0)  # datagrams first seen before t=99 are gone
    assert len(r) == 1


def test_detector_alerts_first_then_on_doubling() -> None:
    d = FragmentDetector(FragmentConfig(cooldown_seconds=10_000))
    counts = []
    for i in range(20):
        for p in nmap_f(1000 + i, ident=i, ts=i * 0.01):
            alerts, _ = d.observe(p)
            counts += [a.extra["datagrams"] for a in alerts]
    assert counts == [1, 2, 4, 8, 16]


def test_detector_disabled() -> None:
    d = FragmentDetector(FragmentConfig(enabled=False))
    assert d.observe(nmap_f(1, 1)[0]) == ([], None)
