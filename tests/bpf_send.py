"""Frame crafter for the XDP integration tests. Runs inside the attacker netns.

usage: bpf_send.py IFACE DST_MAC SRC_IP DST_IP DPORT FLAGS[,FLAGS...] [--ihl N] [--frag-offset N]
       bpf_send.py IFACE --frames HEX[,HEX...]   (whole frames built by the test; the
                                                  first 6 bytes are the destination MAC)

Builds whole Ethernet frames and sends them on an AF_PACKET socket, so every
header field (including broken ones) is under the test's control.
"""

import socket
import struct
import sys
import time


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


def tcp_header(sport: int, dport: int, flags: int, window: int = 1024) -> bytes:
    """A 20-byte TCP header with a zero checksum (only XDP reads these, before any check)."""
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, window, 0, 0)


def ipv4_fragment(src: str, dst: str, payload: bytes, offset: int, more: bool,
                  ip_id: int = 7777, proto: int = 6, ttl: int = 64) -> bytes:
    """One IPv4 fragment: `payload` is the piece; `offset` in bytes (multiple of 8)."""
    fo = (offset // 8) | (0x2000 if more else 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ip_id, fo, ttl, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return b"\x08\x00" + ip + payload


def ipv4_packet(src: str, dst: str, proto: int, l4: bytes, ttl: int = 64,
                ip_id: int = 4343) -> bytes:
    """Ethertype + an unfragmented IPv4 header + `l4` (UDP or TCP, built by the caller)."""
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), ip_id, 0, ttl, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return b"\x08\x00" + ip + l4


def udp_datagram(sport: int, dport: int, payload: bytes) -> bytes:
    """UDP header (checksum 0 = none, legal for IPv4) + payload."""
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp_segment(sport: int, dport: int, payload: bytes, seq: int = 1, flags: int = 0x18) -> bytes:
    """A TCP header (PSH+ACK by default) carrying `payload`."""
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 1024, 0, 0) + payload


def ipv6_packet(src: str, dst: str, chain: list[tuple[int, bytes]], payload: bytes,
                last: int = 6, hops: int = 64) -> bytes:
    """IPv6 header + extension headers `chain` [(header type, body)] + payload.

    Each extension body is padded so that (2 + len) is a multiple of 8, as
    RFC 8200 requires; a fragment header (44) body is exactly 7 bytes.
    """
    exts = b""
    for i, (_kind, body) in enumerate(chain):
        nxt = chain[i + 1][0] if i + 1 < len(chain) else last
        if _kind == 44:
            exts += bytes([nxt]) + body
        else:
            body += b"\x00" * (-(len(body) + 2) % 8)
            exts += bytes([nxt, (len(body) + 2) // 8 - 1]) + body
    first = chain[0][0] if chain else last
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(exts) + len(payload), first, hops,
                      socket.inet_pton(socket.AF_INET6, src),
                      socket.inet_pton(socket.AF_INET6, dst))
    return b"\x86\xdd" + ip6 + exts + payload


def main() -> None:
    if sys.argv[2] == "--frames":
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        sock.bind((sys.argv[1], 0))
        src_mac = sock.getsockname()[4]
        for h in sys.argv[3].split(","):
            f = bytes.fromhex(h)
            sock.send(f[:6] + src_mac + f[6:])  # test gives dst MAC + ethertype + rest
            time.sleep(0.01)  # keep pieces in order
        return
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
