"""TCP connections that already exist when the sensor starts (Phase 11, ADR-0022).

Lab finding: the flow table starts empty. After a (re)start, which the
Phase 10 service does on every failure, upgrade or `systemctl restart`, the
next packet of every connection that was already open is "the first packet of
a flow" to the sensor. A peer's pure ACK, FIN+ACK or keepalive then looks
exactly like an ACK or Maimon probe, one per local port. A browser with ten
connections to one CDN address, or a busy client of a local service, turns
into an `ack_scan` from that address, with reputation points.

The kernel knows which connections exist, so we ask it once at start-up:
`/proc/net/tcp` and `/proc/net/tcp6` list every TCP socket of this network
namespace, whoever owns it, and need no privilege. Each connection still
open is put in the flow table as pre-existing, so its packets are never
probes. They earn no verified identity either: we never saw that handshake.

Format (net/ipv4/tcp_ipv4.c, get_tcp4_sock): one line per socket,
`sl local_address rem_address st ...`, where an address is HEX_IP:HEX_PORT.
The IP is the raw in-memory bytes printed as host-order 32-bit words, so on
a little-endian machine each 4-byte group is reversed.
"""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterator
from pathlib import Path

from pwdog.flow_table import Addr

PROC_FILES = (Path("/proc/net/tcp"), Path("/proc/net/tcp6"))

# TCP states (include/net/tcp_states.h) in which packets may still arrive
# from the peer. LISTEN (0A), SYN_SENT (02) and SYN_RECV (03) are left out:
# the tracepoint reports those handshakes as they finish.
OPEN_STATES = {
    0x01,  # ESTABLISHED
    0x04,  # FIN_WAIT1
    0x05,  # FIN_WAIT2
    0x06,  # TIME_WAIT
    0x07,  # CLOSE (sockets on their way out still get the last ACKs)
    0x08,  # CLOSE_WAIT
    0x09,  # LAST_ACK
    0x0B,  # CLOSING
}
MAX_SOCKETS = 65536  # never let a huge table stall start-up


def _addr(text: str) -> tuple[Addr, int]:
    hex_ip, _, hex_port = text.partition(":")
    raw = bytes.fromhex(hex_ip)
    if len(raw) not in (4, 16):
        raise ValueError(f"bad address {text!r}")
    # Undo the per-word host-order print: unpack as native ints, repack big-endian.
    words = struct.unpack(f"={len(raw) // 4}I", raw)
    ip = ipaddress.ip_address(struct.pack(f">{len(words)}I", *words))
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # an IPv4 connection on a dual-stack socket
    return ip, int(hex_port, 16)


def parse(text: str) -> Iterator[tuple[Addr, int, Addr, int]]:
    """(local, lport, remote, rport) for every open connection in a /proc/net/tcp file."""
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4:
            continue
        try:
            state = int(fields[3], 16)
            if state not in OPEN_STATES:
                continue
            local, lport = _addr(fields[1])
            remote, rport = _addr(fields[2])
        except ValueError:
            continue  # a line we don't understand is skipped, never fatal
        yield local, lport, remote, rport


def existing_connections(
    files: tuple[Path, ...] = PROC_FILES,
) -> list[tuple[Addr, int, Addr, int]]:
    out: list[tuple[Addr, int, Addr, int]] = []
    for path in files:
        try:
            text = path.read_text()
        except OSError:
            continue  # no IPv6 in this kernel/netns
        for conn in parse(text):
            out.append(conn)
            if len(out) >= MAX_SOCKETS:
                return out
    return out
