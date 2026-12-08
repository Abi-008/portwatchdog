#!/usr/bin/env python3
"""Send overlapping IPv4 fragments at the lab target (Phase 3 harness helper).

nmap has no option for overlapping fragments, so the harness uses this.
Each datagram is a TCP SYN to port 80 cut into two pieces whose byte
ranges overlap: piece 1 carries bytes 0..23, piece 2 claims bytes 16..31
with different contents. A host and an IDS that resolve the overlap
differently rebuild different packets: the evasion RFC 3128 describes.

Standard library only. Needs root (raw socket with IP_HDRINCL):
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

LAB_NET = ipaddress.ip_network("10.10.10.0/24")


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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="10.10.10.10")
    ap.add_argument("--count", type=int, default=3)
    args = ap.parse_args()
    dst = ipaddress.ip_address(args.target)
    if dst not in LAB_NET:
        print(f"refusing: {dst} is outside the lab network {LAB_NET}", file=sys.stderr)
        return 2
    # Learn which local address routes to the target (no packet is sent).
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((str(dst), 9))
        src = socket.inet_aton(probe.getsockname()[0])
    d = socket.inet_aton(str(dst))
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for _ in range(max(1, min(args.count, 20))):
        ident = random.randint(1, 0xFFFF)  # noqa: S311 - not security-relevant
        sport = random.randint(30000, 60000)  # noqa: S311
        tcp = struct.pack("!HHIIBBHHH", sport, 80, 1, 0, 5 << 4, 0x02, 1024, 0, 0)
        first = tcp + b"AAAA"  # bytes 0..23
        second = b"BBBBBBBBBBBBBBBB"  # claims bytes 16..31: overlaps 16..23
        sock.sendto(ip_header(src, d, ident, 0, True, len(first)) + first, (str(dst), 0))
        sock.sendto(ip_header(src, d, ident, 16, False, len(second)) + second, (str(dst), 0))
        time.sleep(0.2)
    print(f"sent {args.count} overlapping datagrams to {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
