"""Talk to pwdog-loader: start it, read its events, send it block decisions (ADR-0011).

The loader is the only process with capabilities, and only for the few
milliseconds it takes to attach. This module runs unprivileged. It starts the
loader with an argv list (never a shell), reads one JSON object per line from
its stdout, and writes commands to its stdin.

Loader output is parsed strictly. It is our own program, but it reports
attacker-controlled packet fields, so every value is type- and range-checked
before it reaches the flow table.
"""

from __future__ import annotations

import ipaddress
import json
import os
import select
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from pwdog.flow_table import Addr, Packet

DEFAULT_LOADER = Path("/usr/local/libexec/pwdog/pwdog-loader")
MAX_LINE = 4096
MAX_BLOCK_TTL = 86400


class IngestError(Exception):
    """The loader failed to start, died, or sent something malformed."""


@dataclass(frozen=True)
class PacketEvent:
    ts: float  # seconds, CLOCK_MONOTONIC (same clock as time.monotonic())
    packet: Packet
    ttl: int
    ip_id: int
    window: int
    frag: int
    ip_len: int


@dataclass(frozen=True)
class VerifiedEvent:
    ts: float
    src: Addr
    sport: int
    dst: Addr
    dport: int


@dataclass(frozen=True)
class LocalEvent:
    """We opened a connection to `peer` (kernel SYN_SENT -> ESTABLISHED)."""

    ts: float
    peer: Addr
    pport: int
    local: Addr
    lport: int


@dataclass(frozen=True)
class FragmentEvent:
    """One IP fragment as it arrived, before the kernel reassembled it (Phase 3)."""

    ts: float
    src: Addr
    dst: Addr
    frag_id: int  # IPv4 identification (16 bits) or IPv6 fragment id (32 bits)
    offset: int  # byte offset of this piece within the original payload
    length: int  # payload bytes this piece carries
    more: bool  # more-fragments flag: False on the last piece
    proto: int  # protocol of the whole datagram (6 = TCP)
    ttl: int
    data: bytes  # first <= 24 payload bytes of this piece


@dataclass(frozen=True)
class PayloadEvent:
    """The first bytes of a DNS or HTTP payload to a watched port (Phase 4)."""

    ts: float
    src: Addr
    sport: int
    dst: Addr
    dport: int
    proto: int  # 6 TCP, 17 UDP
    ttl: int
    length: int  # payload length in the packet; data may be a prefix
    seq: int
    data: bytes


@dataclass(frozen=True)
class UdpEvent:
    """An inbound UDP datagram to a (source, port) not reported in the last
    second, that does not answer a datagram we sent (ADR-0024)."""

    ts: float
    src: Addr
    sport: int
    dst: Addr
    dport: int
    ttl: int
    ip_id: int
    length: int  # UDP payload bytes (0 = an empty probe)


@dataclass(frozen=True)
class UnreachEvent:
    """We sent ICMP port unreachable: `src` probed our closed UDP port `dport`.

    Fields are the QUOTED datagram's, as our own kernel received it: the
    port really was probed and is closed. `src` is still only what the
    prober wrote (UDP sources are forgeable; ADR-0001)."""

    ts: float
    src: Addr
    sport: int
    dst: Addr
    dport: int


@dataclass(frozen=True)
class ControlEvent:
    """ready / ack / stats / expired / error lines from the loader."""

    kind: str
    data: dict[str, object]


Event = (
    PacketEvent
    | FragmentEvent
    | PayloadEvent
    | VerifiedEvent
    | LocalEvent
    | UdpEvent
    | UnreachEvent
    | ControlEvent
)
FRAG_DATA_MAX = 24
PAYLOAD_MAX = 512
_HEX = frozenset("0123456789abcdef")


def _hex(obj: dict[str, object], key: str, max_bytes: int) -> bytes:
    raw = obj.get(key)
    if (
        not isinstance(raw, str)
        or len(raw) > 2 * max_bytes
        or len(raw) % 2
        or not _HEX.issuperset(raw)
    ):
        raise IngestError(f"field {key!r} is not lowercase hex of <= {max_bytes} bytes")
    return bytes.fromhex(raw)


CONTROL_KINDS = {"ready", "ack", "stats", "expired", "error"}


def _uint(obj: dict[str, object], key: str, bits: int) -> int:
    value = obj.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < (1 << bits):
        raise IngestError(f"field {key!r} is not a {bits}-bit unsigned int: {value!r}")
    return value


def _addr(obj: dict[str, object], key: str) -> Addr:
    value = obj.get(key)
    if not isinstance(value, str):
        raise IngestError(f"field {key!r} is not an address: {value!r}")
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        raise IngestError(f"field {key!r} is not an address: {value!r}") from None


def parse_line(line: str) -> Event:
    """Turn one loader output line into a typed event. Raises IngestError."""
    if len(line) > MAX_LINE:
        raise IngestError("line too long")
    try:
        obj = json.loads(line)
    except ValueError:
        raise IngestError(f"not JSON: {line[:80]!r}") from None
    if not isinstance(obj, dict):
        raise IngestError("not a JSON object")
    kind = obj.get("kind")
    if kind == "packet":
        ts = _uint(obj, "ts_ns", 64) / 1e9
        pkt = Packet(
            src=_addr(obj, "src"),
            sport=_uint(obj, "sport", 16),
            dst=_addr(obj, "dst"),
            dport=_uint(obj, "dport", 16),
            flags=_uint(obj, "flags", 8),
        )
        return PacketEvent(
            ts=ts,
            packet=pkt,
            ttl=_uint(obj, "ttl", 8),
            ip_id=_uint(obj, "ip_id", 16),
            window=_uint(obj, "window", 16),
            frag=_uint(obj, "frag", 16),
            ip_len=_uint(obj, "ip_len", 16),
        )
    if kind == "fragment":
        data = _hex(obj, "data", FRAG_DATA_MAX)
        mf = _uint(obj, "mf", 1)
        return FragmentEvent(
            ts=_uint(obj, "ts_ns", 64) / 1e9,
            src=_addr(obj, "src"),
            dst=_addr(obj, "dst"),
            frag_id=_uint(obj, "id", 32),
            offset=_uint(obj, "offset", 17),  # 13-bit field x 8 bytes
            length=_uint(obj, "len", 16),
            more=bool(mf),
            proto=_uint(obj, "proto", 8),
            ttl=_uint(obj, "ttl", 8),
            data=data,
        )
    if kind == "payload":
        proto = _uint(obj, "proto", 8)
        if proto not in (6, 17):
            raise IngestError(f"payload proto {proto} is not TCP or UDP")
        return PayloadEvent(
            ts=_uint(obj, "ts_ns", 64) / 1e9,
            src=_addr(obj, "src"),
            sport=_uint(obj, "sport", 16),
            dst=_addr(obj, "dst"),
            dport=_uint(obj, "dport", 16),
            proto=proto,
            ttl=_uint(obj, "ttl", 8),
            length=_uint(obj, "len", 16),
            seq=_uint(obj, "seq", 32),
            data=_hex(obj, "data", PAYLOAD_MAX),
        )
    if kind == "udp":
        return UdpEvent(
            ts=_uint(obj, "ts_ns", 64) / 1e9,
            src=_addr(obj, "src"),
            sport=_uint(obj, "sport", 16),
            dst=_addr(obj, "dst"),
            dport=_uint(obj, "dport", 16),
            ttl=_uint(obj, "ttl", 8),
            ip_id=_uint(obj, "ip_id", 16),
            length=_uint(obj, "len", 16),
        )
    if kind == "unreach":
        if _uint(obj, "proto", 8) != 17:
            raise IngestError("unreach for a protocol other than UDP")
        return UnreachEvent(
            ts=_uint(obj, "ts_ns", 64) / 1e9,
            src=_addr(obj, "src"),
            sport=_uint(obj, "sport", 16),
            dst=_addr(obj, "dst"),
            dport=_uint(obj, "dport", 16),
        )
    if kind == "verified":
        return VerifiedEvent(
            ts=_uint(obj, "ts_ns", 64) / 1e9,
            src=_addr(obj, "src"),
            sport=_uint(obj, "sport", 16),
            dst=_addr(obj, "dst"),
            dport=_uint(obj, "dport", 16),
        )
    if kind == "local_established":
        return LocalEvent(
            ts=_uint(obj, "ts_ns", 64) / 1e9,
            peer=_addr(obj, "src"),
            pport=_uint(obj, "sport", 16),
            local=_addr(obj, "dst"),
            lport=_uint(obj, "dport", 16),
        )
    if kind in CONTROL_KINDS:
        return ControlEvent(kind=str(kind), data=obj)
    raise IngestError(f"unknown event kind {kind!r}")


class Loader:
    """A running pwdog-loader child process."""

    def __init__(
        self,
        loader: Path | str,
        iface: str,
        ready_timeout: float = 10.0,
        tcp_ports: tuple[int, ...] = (),
        udp_ports: tuple[int, ...] = (),
    ) -> None:
        path = Path(loader)
        if not path.is_file():
            raise IngestError(f"loader not found: {path} (run: make bpf && make caps)")
        argv = [str(path), "--iface", iface]
        for flag, ports in (("--tcp-ports", tcp_ports), ("--udp-ports", udp_ports)):
            if ports:
                if not all(isinstance(p, int) and 1 <= p <= 65535 for p in ports):
                    raise ValueError(f"bad {flag}: {ports!r}")
                argv += [flag, ",".join(str(p) for p in ports)]
        # argv list, no shell: the interface name can't inject anything.
        self.proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._buf = ""
        ready = self._wait_for("ready", ready_timeout)
        self.mode = str(ready.data.get("mode", "unknown"))
        # "tcx" when the egress program is attached (UDP detection on), else "off".
        self.egress = str(ready.data.get("egress", "off"))
        self.ifindex = ready.data.get("ifindex")

    # -------------------------------------------------------------- reading
    def _read_line(self, timeout: float) -> str | None:
        if self.proc.stdout is None:
            raise IngestError("loader stdout not connected")
        while "\n" not in self._buf:
            r, _, _ = select.select([self.proc.stdout], [], [], timeout)
            if not r:
                return None
            chunk = os.read(self.proc.stdout.fileno(), 65536).decode("utf-8", "replace")
            if not chunk:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise IngestError(f"loader exited: {err.strip() or self.proc.poll()}")
            self._buf += chunk
            if len(self._buf) > 1 << 20:
                raise IngestError("loader output not line-framed")
        line, self._buf = self._buf.split("\n", 1)
        return line

    def _wait_for(self, kind: str, timeout: float) -> ControlEvent:
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            line = self._read_line(left)
            if line is None:
                break
            ev = parse_line(line)
            if isinstance(ev, ControlEvent) and ev.kind == kind:
                return ev
            if isinstance(ev, ControlEvent) and ev.kind == "error":
                raise IngestError(f"loader error: {ev.data.get('msg')}")
        raise IngestError(f"loader sent no {kind!r} within {timeout}s")

    def events(self, timeout: float = 0.5) -> Iterator[Event | None]:
        """Yield events forever; yields None when `timeout` passes with nothing,
        so the caller can do periodic work (expiry) without a second thread."""
        while True:
            line = self._read_line(timeout)
            if line is None:
                yield None
                continue
            try:
                yield parse_line(line)
            except IngestError as exc:
                yield ControlEvent(kind="error", data={"msg": str(exc)})

    # -------------------------------------------------------------- commands
    def _send(self, cmd: str) -> None:
        if self.proc.stdin is None or self.proc.stdin.closed:
            raise IngestError("loader stdin closed")
        self.proc.stdin.write(cmd + "\n")
        self.proc.stdin.flush()

    def block(self, addr: Addr | str, ttl: int) -> None:
        """Ask the kernel to drop `addr` for `ttl` seconds (ADR-0005: always expires).
        Policy (verified? allowlisted?) is the caller's job: see gate.py (Phase 9)."""
        ip = ipaddress.ip_address(addr)  # raises on anything that isn't an address
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= MAX_BLOCK_TTL:
            raise ValueError(f"ttl must be 1..{MAX_BLOCK_TTL} seconds")
        self._send(f"block {ip} {ttl}")

    def unblock(self, addr: Addr | str) -> None:
        self._send(f"unblock {ipaddress.ip_address(addr)}")

    def request_stats(self) -> None:
        self._send("stats")

    def close(self, timeout: float = 5.0) -> None:
        """Closing stdin makes the loader exit; its BPF link then detaches XDP."""
        if self.proc.poll() is None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                self.proc.wait(timeout)

    def __enter__(self) -> Loader:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
