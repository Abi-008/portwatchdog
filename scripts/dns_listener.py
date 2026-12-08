#!/usr/bin/env python3
"""A minimal DNS server for the lab that refuses every query (Phase 4 harness helper).

A zone transfer (AXFR) runs over TCP, so the attacker's query is only sent
after a completed handshake: something must be listening. This listener
completes the handshake, reads the query, and answers REFUSED, which is what
a correctly configured server says to an anonymous AXFR. The sensor still
sees, and alerts on, the attempt.

Standard library only, no privileges: it listens on an unprivileged port
(default 8053) on the lab address, TCP and UDP.

    python3 scripts/dns_listener.py --addr 10.10.10.10 --port 8053
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import socketserver
import struct
import sys
import threading

LAB_NET = ipaddress.ip_network("10.10.10.0/24")
RCODE_REFUSED = 5


def refuse(query: bytes) -> bytes | None:
    """Echo the header and question back with QR=1 and RCODE=REFUSED."""
    if len(query) < 12:
        return None
    ident, flags = struct.unpack("!HH", query[:4])
    if flags & 0x8000:
        return None  # a response, not a query
    opcode = flags & 0x7800
    # Keep only the first question so the reply is never larger than the query.
    qd = 12
    while qd < len(query) and query[qd] != 0:
        if query[qd] > 63:
            return None
        qd += query[qd] + 1
    qd += 5
    if qd > len(query):
        return None
    reply_flags = 0x8000 | opcode | (flags & 0x0100) | RCODE_REFUSED
    return struct.pack("!HHHHHH", ident, reply_flags, 1, 0, 0, 0) + query[12:qd]


class Udp(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        reply = refuse(data[:512])
        if reply:
            sock.sendto(reply, self.client_address)


class Tcp(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5)
        try:
            head = self.request.recv(2)
            if len(head) < 2:
                return
            (n,) = struct.unpack("!H", head)
            query = b""
            while len(query) < min(n, 4096):
                chunk = self.request.recv(min(n, 4096) - len(query))
                if not chunk:
                    return
                query += chunk
            reply = refuse(query)
            if reply:
                self.request.sendall(struct.pack("!H", len(reply)) + reply)
        except OSError:
            return


class ThreadingUdp(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class ThreadingTcp(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--addr", default="10.10.10.10")
    ap.add_argument("--port", type=int, default=8053)
    args = ap.parse_args()
    if ipaddress.ip_address(args.addr) not in LAB_NET:
        print(f"refusing: {args.addr} is outside the lab network {LAB_NET}", file=sys.stderr)
        return 2
    try:
        udp = ThreadingUdp((args.addr, args.port), Udp)
        tcp = ThreadingTcp((args.addr, args.port), Tcp)
    except OSError as exc:
        print(f"dns_listener: {exc}", file=sys.stderr)
        return 1
    threading.Thread(target=udp.serve_forever, daemon=True).start()
    print(f"refusing DNS on {args.addr}:{args.port} (tcp+udp); Ctrl+C to stop", flush=True)
    try:
        tcp.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        udp.shutdown()
        tcp.server_close()
        udp.server_close()
    return 0


if __name__ == "__main__":
    socket.setdefaulttimeout(10)
    sys.exit(main())
