#!/usr/bin/env python3
"""Send overlapping IPv4 fragments at the lab target (Phase 3 harness helper).

nmap has no option for overlapping fragments, so the harness uses this.
Each datagram is a TCP SYN to port 80 cut into two pieces whose byte
ranges overlap: piece 1 carries bytes 0..23, piece 2 claims bytes 16..31
with different contents. A host and an IDS that resolve the overlap
differently rebuild different packets: the evasion RFC 3128 describes.

Why layer 2 (AF_PACKET) and not a raw IP socket: a raw IP socket's packets
still pass the sender's own netfilter LOCAL_OUT hook. On any attacker box
with conntrack loaded (Docker, ufw, NAT: Kali with Docker does), the
nf_defrag_ipv4 module reassembles outgoing fragments there, and since
Linux 4.19 (CVE-2018-5391 fix) the kernel *discards* datagrams whose
fragments overlap. The probe then silently sends nothing. Writing whole
Ethernet frames on an AF_PACKET socket goes below netfilter, so the
fragments reach the wire exactly as built.

Standard library only. Needs root (AF_PACKET raw socket):
    sudo python3 scripts/frag_probe.py --target 10.10.10.10 --count 3
"""

from __future__ import annotations

import argparse
import ipaddress
import random
import socket
import struct
import sys
import time
from pathlib import Path

LAB_NET = ipaddress.ip_network("10.10.10.0/24")
ETH_P_IP = 0x0800


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def ip_header(src: bytes, dst: bytes, ident: int, offset: int, more: bool, plen: int) -> bytes:
    fo = (offset // 8) | (0x2000 if more else 0)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + plen, ident, fo, 64, 6, 0, src, dst)
    return hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]


def route_iface(dst: ipaddress.IPv4Address) -> str:
    """The interface the kernel routes `dst` through, read from /proc/net/route.

    Refuses a route via a gateway: the lab target must be on-link, so the
    frame's destination MAC is the target's own.
    """
    best: tuple[int, str, int] | None = None  # (prefix length, iface, gateway)
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        f = line.split()
        if len(f) < 8:
            continue
        net, gw, mask = (int(x, 16) for x in (f[1], f[2], f[7]))
        # /proc/net/route prints addresses as little-endian hex.
        net_a = ipaddress.IPv4Address(struct.pack("<I", net))
        mask_a = ipaddress.IPv4Address(struct.pack("<I", mask))
        plen = bin(int(mask_a)).count("1")
        if int(dst) & int(mask_a) == int(net_a) and (best is None or plen > best[0]):
            best = (plen, f[0], gw)
    if best is None:
        raise OSError(f"no route to {dst}")
    if best[2] != 0:
        raise OSError(f"{dst} is routed via a gateway, not on-link on {best[1]}")
    return best[1]


def neighbour_mac(dst: ipaddress.IPv4Address, iface: str) -> bytes:
    """The target's MAC from the ARP cache, triggering ARP once if needed."""
    for attempt in range(20):
        for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
            f = line.split()
            # IP, HW type, flags, MAC, mask, device; flags 0x0 = incomplete.
            if len(f) >= 6 and f[0] == str(dst) and f[5] == iface and f[2] != "0x0":
                return bytes.fromhex(f[3].replace(":", ""))
        if attempt == 0:  # one UDP datagram to the discard port makes the kernel ARP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(b"", (str(dst), 9))
        time.sleep(0.1)
    raise OSError(f"no ARP reply from {dst} on {iface}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="10.10.10.10")
    ap.add_argument("--count", type=int, default=3)
    args = ap.parse_args()
    dst = ipaddress.ip_address(args.target)
    if not isinstance(dst, ipaddress.IPv4Address) or dst not in LAB_NET:
        print(f"refusing: {dst} is outside the lab network {LAB_NET}", file=sys.stderr)
        return 2
    try:
        iface = route_iface(dst)
        # Learn which local address routes to the target (no packet is sent).
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((str(dst), 9))
            src = socket.inet_aton(probe.getsockname()[0])
        src_mac = bytes.fromhex(
            Path(f"/sys/class/net/{iface}/address").read_text().strip().replace(":", ""))
        dst_mac = neighbour_mac(dst, iface)
    except OSError as exc:
        print(f"frag_probe: {exc}", file=sys.stderr)
        return 1
    d = socket.inet_aton(str(dst))
    eth = dst_mac + src_mac + struct.pack("!H", ETH_P_IP)
    count = max(1, min(args.count, 20))
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP)) as sock:
        sock.bind((iface, 0))
        for _ in range(count):
            ident = random.randint(1, 0xFFFF)  # noqa: S311 - not security-relevant
            sport = random.randint(30000, 60000)  # noqa: S311
            tcp = struct.pack("!HHIIBBHHH", sport, 80, 1, 0, 5 << 4, 0x02, 1024, 0, 0)
            first = tcp + b"AAAA"  # bytes 0..23
            second = b"BBBBBBBBBBBBBBBB"  # claims bytes 16..31: overlaps 16..23
            sock.send(eth + ip_header(src, d, ident, 0, True, len(first)) + first)
            sock.send(eth + ip_header(src, d, ident, 16, False, len(second)) + second)
            time.sleep(0.2)
    print(f"sent {count} overlapping datagrams to {dst} via {iface} (layer 2)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
