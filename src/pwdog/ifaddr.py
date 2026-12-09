"""Interface addresses over rtnetlink, and a probe of the service's network sandbox.

Why this module exists (ADR-0023): the systemd unit forbids the sensor every
IP socket (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`) and every IP packet
(`IPAddressDeny=any`), so the sensor cannot reach the network even if an
attacker took over the Python process. Until then the sensor read its IPv4
address with `ioctl(SIOCGIFADDR)` on an AF_INET socket: the one reason the
unit had to allow AF_INET. Here the same answer comes from the kernel's
routing netlink family instead, which can describe the network but cannot
send a packet anywhere.

rtnetlink in brief: a netlink socket is a message channel between a process
and the kernel, not a network connection. We send one RTM_GETADDR request
with NLM_F_DUMP ("give me every address"); the kernel answers with one
RTM_NEWADDR message per address and a final NLMSG_DONE. Each RTM_NEWADDR is
an `ifaddrmsg` header (family, prefix length, flags, scope, interface index)
followed by type-length-value attributes; IFA_ADDRESS carries the address.
Reading addresses needs no capability.

Every length and offset in the reply is checked before use: these bytes come
from the kernel, but a parser that trusts lengths is a bug waiting for a
fuzzer.
"""

from __future__ import annotations

import errno
import ipaddress
import os
import socket
import struct
from collections.abc import Iterator
from pathlib import Path

Addr = ipaddress.IPv4Address | ipaddress.IPv6Address

# <linux/netlink.h> and <linux/rtnetlink.h> / <linux/if_addr.h>
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLM_F_REQUEST = 0x01
NLM_F_DUMP = 0x300
RTM_NEWADDR = 20
RTM_GETADDR = 22
IFA_ADDRESS = 1
IFA_LOCAL = 2

NLMSGHDR = struct.Struct("=IHHII")  # len, type, flags, seq, pid
IFADDRMSG = struct.Struct("=BBBBI")  # family, prefixlen, flags, scope, index
RTATTR = struct.Struct("=HH")  # len, type
MAX_REPLY = 1 << 20  # stop reading after 1 MiB: no real host has that many addresses


def _align4(n: int) -> int:
    return (n + 3) & ~3


def ifindex(iface: str) -> int:
    """The interface's index, from sysfs (no socket needed).

    The name is validated first: it ends up in a path.
    """
    if not iface or len(iface) > 15 or "/" in iface or iface in (".", ".."):
        raise ValueError(f"bad interface name {iface!r}")
    return int(Path("/sys/class/net", iface, "ifindex").read_text().strip())


def parse_addresses(data: bytes, index: int) -> tuple[set[Addr], bool]:
    """Addresses of interface `index` in a buffer of netlink messages.

    Returns (addresses, done): done is True once NLMSG_DONE was seen.
    Raises OSError if the kernel answered with an error.
    """
    found: set[Addr] = set()
    off = 0
    while off + NLMSGHDR.size <= len(data):
        mlen, mtype, _flags, _seq, _pid = NLMSGHDR.unpack_from(data, off)
        if mlen < NLMSGHDR.size or off + mlen > len(data):
            break  # truncated or malformed: stop, never read past the buffer
        body = data[off + NLMSGHDR.size : off + mlen]
        if mtype == NLMSG_DONE:
            return found, True
        if mtype == NLMSG_ERROR:
            code = struct.unpack_from("=i", body)[0] if len(body) >= 4 else -errno.EIO
            if code != 0:
                raise OSError(-code, os.strerror(-code))
        elif mtype == RTM_NEWADDR and len(body) >= IFADDRMSG.size:
            family, _plen, _fl, _scope, idx = IFADDRMSG.unpack_from(body)
            if idx == index and family in (socket.AF_INET, socket.AF_INET6):
                addr = _address(body[IFADDRMSG.size :], family)
                if addr is not None:
                    found.add(addr)
        off += _align4(mlen)
    return found, False


def _address(attrs: bytes, family: int) -> Addr | None:
    """IFA_LOCAL if present (the host's own address on point-to-point links),
    else IFA_ADDRESS."""
    want = 4 if family == socket.AF_INET else 16
    values: dict[int, bytes] = {}
    for kind, value in _attributes(attrs):
        if kind in (IFA_ADDRESS, IFA_LOCAL) and len(value) == want:
            values[kind] = value
    raw = values.get(IFA_LOCAL) or values.get(IFA_ADDRESS)
    if raw is None:
        return None
    return ipaddress.IPv4Address(raw) if want == 4 else ipaddress.IPv6Address(raw)


def _attributes(buf: bytes) -> Iterator[tuple[int, bytes]]:
    off = 0
    while off + RTATTR.size <= len(buf):
        alen, kind = RTATTR.unpack_from(buf, off)
        if alen < RTATTR.size or off + alen > len(buf):
            return
        yield kind, buf[off + RTATTR.size : off + alen]
        off += _align4(alen)


def interface_addresses(iface: str) -> set[Addr]:
    """Every IPv4 and IPv6 address on `iface`, read over rtnetlink.

    Needs no capability and no IP socket. Raises OSError (or ValueError for
    a bad name) if the interface or netlink is unavailable.
    """
    index = ifindex(iface)
    found: set[Addr] = set()
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as s:
        s.settimeout(2.0)
        s.bind((0, 0))  # kernel assigns our port id
        seq = 1
        req = NLMSGHDR.pack(
            NLMSGHDR.size + IFADDRMSG.size, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq, 0
        ) + IFADDRMSG.pack(socket.AF_UNSPEC, 0, 0, 0, 0)
        s.sendto(req, (0, 0))  # (pid 0, groups 0) = the kernel
        total = 0
        while total < MAX_REPLY:
            data = s.recv(65536)
            if not data:
                break
            total += len(data)
            addrs, done = parse_addresses(data, index)
            found |= addrs
            if done:
                return found
    raise OSError(errno.EIO, "netlink address dump did not finish")


def ip_sockets_refused() -> bool:
    """Is this process forbidden from creating IP sockets?

    The sensor reports this at start-up and in `pwdog status`, so the
    operator can see, from inside the running service, that the sandbox
    is in force. Creating an unconnected UDP socket sends nothing. systemd's
    RestrictAddressFamilies= makes socket() fail with EAFNOSUPPORT.
    """
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.socket(family, socket.SOCK_DGRAM).close()
        except OSError as exc:
            if exc.errno not in (errno.EAFNOSUPPORT, errno.EPERM, errno.EACCES):
                return False  # failed for some other reason: don't claim a sandbox
            continue
        return False
    return True
