"""Interface addresses over rtnetlink, and the sandbox probe (ADR-0023)."""

from __future__ import annotations

import errno
import ipaddress
import socket
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from pwdog import ifaddr
from pwdog.ifaddr import (
    IFA_ADDRESS,
    IFA_LOCAL,
    IFADDRMSG,
    NLMSG_DONE,
    NLMSG_ERROR,
    NLMSGHDR,
    RTATTR,
    RTM_NEWADDR,
)

ROOT = Path(__file__).resolve().parents[1]


def _attr(kind: int, value: bytes) -> bytes:
    raw = RTATTR.pack(RTATTR.size + len(value), kind) + value
    return raw + b"\0" * (-len(raw) % 4)


def _msg(mtype: int, body: bytes) -> bytes:
    raw = NLMSGHDR.pack(NLMSGHDR.size + len(body), mtype, 0, 1, 0) + body
    return raw + b"\0" * (-len(raw) % 4)


def _addr(index: int, family: int, *attrs: bytes) -> bytes:
    return _msg(RTM_NEWADDR, IFADDRMSG.pack(family, 24, 0, 0, index) + b"".join(attrs))


DONE = _msg(NLMSG_DONE, struct.pack("=i", 0))
V4 = socket.inet_pton(socket.AF_INET, "10.10.10.10")
V6 = socket.inet_pton(socket.AF_INET6, "fe80::1")
LOOPBACK = socket.inet_pton(socket.AF_INET, "127.0.0.1")


def test_parses_addresses_of_the_wanted_interface_only() -> None:
    data = (
        _addr(3, socket.AF_INET, _attr(IFA_ADDRESS, V4))
        + _addr(3, socket.AF_INET6, _attr(IFA_ADDRESS, V6))
        + _addr(1, socket.AF_INET, _attr(IFA_ADDRESS, LOOPBACK))
        + DONE
    )
    found, done = ifaddr.parse_addresses(data, 3)
    assert done
    assert found == {ipaddress.ip_address("10.10.10.10"), ipaddress.ip_address("fe80::1")}


def test_local_wins_over_peer_address_on_point_to_point_links() -> None:
    peer = socket.inet_pton(socket.AF_INET, "192.0.2.1")
    found, _ = ifaddr.parse_addresses(
        _addr(5, socket.AF_INET, _attr(IFA_ADDRESS, peer), _attr(IFA_LOCAL, V4)), 5
    )
    assert found == {ipaddress.ip_address("10.10.10.10")}


@pytest.mark.parametrize(
    "data",
    [
        _addr(3, socket.AF_INET, _attr(IFA_ADDRESS, V4))[:-3],  # truncated message
        NLMSGHDR.pack(4, RTM_NEWADDR, 0, 1, 0) + b"\0" * 32,  # length below header size
        _msg(RTM_NEWADDR, IFADDRMSG.pack(socket.AF_INET, 24, 0, 0, 3) + RTATTR.pack(200, 1)),
        _addr(3, socket.AF_INET, _attr(IFA_ADDRESS, V4[:3])),  # wrong address length
        _addr(3, socket.AF_PACKET, _attr(IFA_ADDRESS, V4)),  # not an IP family
    ],
)
def test_malformed_replies_yield_nothing_and_never_overread(data: bytes) -> None:
    assert ifaddr.parse_addresses(data, 3) == (set(), False)


def test_kernel_error_reply_raises() -> None:
    err = _msg(NLMSG_ERROR, struct.pack("=i", -errno.EPERM) + b"\0" * 16)
    with pytest.raises(OSError) as exc:
        ifaddr.parse_addresses(err, 3)
    assert exc.value.errno == errno.EPERM


@pytest.mark.parametrize("name", ["", "../lo", "a/b", ".", "..", "x" * 16])
def test_bad_interface_names_are_rejected(name: str) -> None:
    with pytest.raises(ValueError):
        ifaddr.ifindex(name)


def test_reads_loopback_over_real_netlink() -> None:
    assert ipaddress.ip_address("127.0.0.1") in ifaddr.interface_addresses("lo")


def test_missing_interface_is_an_error() -> None:
    with pytest.raises(OSError):
        ifaddr.interface_addresses("pwdog-none0")


def test_probe_says_allowed_outside_a_sandbox() -> None:
    assert ifaddr.ip_sockets_refused() is False


def test_probe_says_refused_when_both_ip_families_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(family: int, *_: object) -> socket.socket:
        raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")

    monkeypatch.setattr(ifaddr.socket, "socket", refuse)
    assert ifaddr.ip_sockets_refused() is True


def test_probe_does_not_claim_a_sandbox_for_unrelated_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def busy(family: int, *_: object) -> socket.socket:
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(ifaddr.socket, "socket", busy)
    assert ifaddr.ip_sockets_refused() is False


@pytest.mark.skipif(sys.platform != "linux" or __import__("platform").machine() != "x86_64",
                    reason="seccomp stand-in is x86_64 only")  # fmt: skip
def test_addresses_and_probe_under_an_address_family_filter() -> None:
    """The unit's RestrictAddressFamilies, imitated with seccomp: no IP
    sockets, yet the address read works and the probe reports the sandbox."""
    code = (
        "import socket; from pwdog import ifaddr;"
        "assert ifaddr.ip_sockets_refused();"
        "print(sorted(map(str, ifaddr.interface_addresses('lo'))))"
    )
    res = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "no_inet.py"), "--", sys.executable, "-c", code],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert res.returncode == 0, res.stderr
    assert "127.0.0.1" in res.stdout
