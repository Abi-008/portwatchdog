"""Allowlist parsing: strict, because an allowlist mistake decides who can be blocked."""

import ipaddress

import pytest

from pwdog.netset import NetSet, NetSetError, parse_network


def test_membership_v4_and_v6() -> None:
    ns = NetSet.parse(["10.10.10.0/24", "192.168.1.1", "fd00::/64"])
    assert "10.10.10.77" in ns
    assert ipaddress.ip_address("192.168.1.1") in ns
    assert "192.168.1.2" not in ns
    assert "fd00::1" in ns
    assert "fd01::1" not in ns


def test_ipv4_mapped_ipv6_matches_ipv4_entry() -> None:
    assert "::ffff:10.10.10.5" in NetSet.parse(["10.10.10.0/24"])


def test_garbage_is_not_a_member() -> None:
    ns = NetSet.parse(["10.0.0.0/8"])
    assert "not-an-ip" not in ns
    assert 42 not in ns


def test_host_bits_set_is_rejected() -> None:
    with pytest.raises(NetSetError, match="host bits"):
        parse_network("10.10.10.5/24")


@pytest.mark.parametrize("too_wide", ["0.0.0.0/0", "10.0.0.0/7", "::/0", "fd00::/15"])
def test_overly_broad_entries_are_rejected(too_wide: str) -> None:
    with pytest.raises(NetSetError, match="wider than"):
        parse_network(too_wide)


def test_all_errors_reported_together() -> None:
    with pytest.raises(NetSetError) as exc:
        NetSet.parse(["10.0.0.1/24", "nonsense", "0.0.0.0/0"])
    msg = str(exc.value)
    assert "host bits" in msg and "nonsense" in msg and "wider than" in msg


def test_duplicates_collapse() -> None:
    assert len(NetSet.parse(["10.0.0.0/8", "10.0.0.0/8"])) == 1
