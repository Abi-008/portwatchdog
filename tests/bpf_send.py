"""Frame crafter for the XDP integration tests. Runs inside the attacker netns.

usage: bpf_send.py IFACE DST_MAC SRC_IP DST_IP DPORT FLAGS[,FLAGS...] [--ihl N] [--frag-offset N]

Builds whole Ethernet frames and sends them on an AF_PACKET socket, so every
header field (including broken ones) is under the test's control.
"""

import socket
import struct
import sys


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def frame(src_mac: bytes, dst_mac: bytes, src: str, dst: str, dport: int, flags: int,
          ihl: int = 5, frag_offset: int = 0, ttl: int = 64, ip_id: int = 4242) -> bytes:
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    tcp = struct.pack("!HHIIBBHHH", 40000, dport, 1, 0, 5 << 4, flags, 1024, 0, 0)
    pseudo = s + d + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, 20 + len(tcp), ip_id,
                     frag_offset, ttl, 6, 0, s, d)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return dst_mac + src_mac + b"\x08\x00" + ip + tcp


def main() -> None:
    iface, dst_mac, src, dst, dport, flags = sys.argv[1:7]
    opts = dict(zip(sys.argv[7::2], sys.argv[8::2], strict=True))
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    src_mac = sock.getsockname()[4]
    for f in flags.split(","):
        sock.send(frame(src_mac, bytes.fromhex(dst_mac.replace(":", "")), src, dst,
                        int(dport), int(f, 0), ihl=int(opts.get("--ihl", 5)),
                        frag_offset=int(opts.get("--frag-offset", 0))))


if __name__ == "__main__":
    main()
