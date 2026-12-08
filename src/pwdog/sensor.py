"""`python -m pwdog.sensor`: run the ingest pipeline and log every event as JSON lines.

Phase 1 scope: config -> loader (XDP + tracepoint) -> flow table -> JSONL on
stdout. Detection (Phase 2) and enforcement (gate, Phase 9) plug in here later.
This process holds no capabilities; only the loader it starts does, briefly.
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import signal
import socket
import struct
import sys
import time
from pathlib import Path
from types import FrameType

from pwdog.config_manager import DEFAULT_PATH, ConfigError, ConfigManager
from pwdog.flow_table import ACK, FIN, PSH, RST, SYN, URG, Addr, FlowTable
from pwdog.ingest import (
    DEFAULT_LOADER,
    ControlEvent,
    IngestError,
    Loader,
    LocalEvent,
    PacketEvent,
    VerifiedEvent,
)
from pwdog.signature_scan_detector import SignatureScanDetector

SIOCGIFADDR = 0x8915
ECE_CWR = 0xC0
FLAG_NAMES = ((FIN, "F"), (SYN, "S"), (RST, "R"), (PSH, "P"), (ACK, "A"), (URG, "U"))


def flag_string(flags: int) -> str:
    """tcpdump-style flag letters: 0x29 -> 'FPU' (Xmas), 0 -> '' (NULL)."""
    s = "".join(ch for bit, ch in FLAG_NAMES if flags & bit)
    return s + ("+" if flags & ECE_CWR else "")


def local_addresses(iface: str) -> set[Addr]:
    """The addresses on the monitored interface, read without privilege.

    XDP sees only inbound frames, so 'local' means 'one of the addresses this
    interface answers to': packets from these are ours, not a remote's.
    """
    addrs: set[Addr] = set()
    try:  # primary IPv4 address
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            req = struct.pack("256s", iface.encode()[:15])
            res = fcntl.ioctl(s.fileno(), SIOCGIFADDR, req)
            addrs.add(ipaddress.IPv4Address(res[20:24]))
    except OSError:
        pass
    try:  # IPv6: /proc/net/if_inet6 lines are "<hex addr> idx plen scope flags name"
        for line in Path("/proc/net/if_inet6").read_text().splitlines():
            parts = line.split()
            if len(parts) == 6 and parts[5] == iface:
                addrs.add(ipaddress.IPv6Address(bytes.fromhex(parts[0])))
    except OSError:
        pass
    return addrs


def emit(record: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def run(config_path: Path, loader_path: Path, packets: bool = True) -> int:
    try:
        manager = ConfigManager(config_path)
    except ConfigError as exc:
        print(f"pwdog: {exc}", file=sys.stderr)
        return 2
    cfg = manager.get_config()
    local = local_addresses(cfg.interface)
    table = FlowTable(cfg.flow_table, is_local=lambda a: a in local)
    signature = SignatureScanDetector(cfg.detection.signature)

    stop = False

    def on_signal(signum: int, frame: FrameType | None) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    try:
        loader = Loader(loader_path, cfg.interface)
    except IngestError as exc:
        print(f"pwdog: {exc}", file=sys.stderr)
        return 1

    emit(
        {
            "event": "started",
            "iface": cfg.interface,
            "xdp_mode": loader.mode,
            "mode": cfg.mode,
            "local": sorted(str(a) for a in local),
        }
    )
    last_expire = time.monotonic()
    with loader:
        try:
            for ev in loader.events(timeout=0.5):
                if stop:
                    break
                if isinstance(ev, PacketEvent):
                    flow = table.observe(ev.packet, ev.ts)
                    alert = signature.observe(ev.packet, flow, ev.ts, ev.ttl, ev.window)
                    if alert is not None:
                        record = alert.as_dict()
                        # Alerts still fire for allowlisted sources; the
                        # allowlist only ever stops enforcement (ADR-0001).
                        record["allowlisted"] = ev.packet.src in cfg.allowlist
                        record["wall"] = round(time.time(), 3)  # for cross-VM scoring
                        emit(record)
                    if not packets:
                        continue
                    src = table.source(ev.packet.src)
                    emit(
                        {
                            "event": "packet",
                            "ts": round(ev.ts, 6),
                            "src": str(ev.packet.src),
                            "sport": ev.packet.sport,
                            "dst": str(ev.packet.dst),
                            "dport": ev.packet.dport,
                            "flags": flag_string(ev.packet.flags),
                            "ttl": ev.ttl,
                            "ip_id": ev.ip_id,
                            "window": ev.window,
                            "flow_state": flow.state.value,
                            "src_ports": src.evidence if src else 0,
                        }
                    )
                elif isinstance(ev, VerifiedEvent):
                    if ev.dst not in local:  # another interface's socket: not ours to judge
                        continue
                    table.mark_verified(ev.src, ev.sport, ev.dst, ev.dport, ev.ts)
                    signature.handshake_verified(ev.src, ev.dport)
                    emit(
                        {
                            "event": "verified",
                            "ts": round(ev.ts, 6),
                            "src": str(ev.src),
                            "sport": ev.sport,
                            "dst": str(ev.dst),
                            "dport": ev.dport,
                        }
                    )
                elif isinstance(ev, LocalEvent):
                    if ev.local not in local:
                        continue
                    table.mark_local(ev.peer, ev.pport, ev.local, ev.lport, ev.ts)
                elif isinstance(ev, ControlEvent):
                    emit(
                        {
                            "event": f"loader_{ev.kind}",
                            **{k: v for k, v in ev.data.items() if k != "kind"},
                        }
                    )
                now = time.monotonic()
                if now - last_expire >= 1.0:
                    table.expire(now)
                    last_expire = now
        except IngestError as exc:
            if not stop:  # Ctrl+C reaches the loader too; its exit is expected then
                print(f"pwdog: {exc}", file=sys.stderr)
                return 1
    emit(
        {
            "event": "stopped",
            "flows": len(table),
            "flow_evictions": dict(table.counters.flow_evictions),
            "source_evictions": table.counters.source_evictions,
        }
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pwdog", description=__doc__)
    ap.add_argument("--config", type=Path, default=DEFAULT_PATH)
    ap.add_argument("--loader", type=Path, default=DEFAULT_LOADER)
    ap.add_argument("--alerts-only", action="store_true", help="don't log every packet")
    args = ap.parse_args(argv)
    return run(args.config, args.loader, packets=not args.alerts_only)


if __name__ == "__main__":
    sys.exit(main())
