"""`python -m pwdog.sensor`: run the ingest pipeline and log every event as JSON lines.

Pipeline: config -> loader (XDP + tracepoint) -> flow table -> detectors ->
JSONL on stdout. Detectors: signature (Phase 2), slow scan and fragment
evasion (Phase 3), DNS/HTTP application recon (Phase 4), UDP port scans
(ADR-0024). Every alert updates
its source's profile (Phase 6), whose threat score and reputation ride along
on the alert. The CLI queries the running sensor over a Unix socket (Phase 8,
`pwdog.control`); SIGHUP or `reload` re-reads the config. Enforcement (gate,
Phase 9) plugs in here later.
This process holds no capabilities; only the loader it starts does, briefly.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import signal
import sys
import time
from collections import deque
from pathlib import Path
from types import FrameType

from pwdog import __version__, privdrop
from pwdog.app_detector import AppDetector
from pwdog.config_manager import DEFAULT_PATH, Config, ConfigError, ConfigManager
from pwdog.control import ControlError, ControlServer, Request
from pwdog.flow_table import (
    ACK,
    FIN,
    PSH,
    RST,
    SYN,
    URG,
    Addr,
    FlowState,
    FlowTable,
    Packet,
    flow_key,
)
from pwdog.fragment_detector import FragmentDetector
from pwdog.gate import BlockRefused, Gate, default_gateways, dns_servers
from pwdog.ifaddr import interface_addresses, ip_sockets_refused
from pwdog.ingest import (
    DEFAULT_LOADER,
    ControlEvent,
    FragmentEvent,
    IngestError,
    Loader,
    LocalEvent,
    PacketEvent,
    PayloadEvent,
    UdpEvent,
    UnreachEvent,
    VerifiedEvent,
)
from pwdog.logger import EventLog, LogSetupError
from pwdog.profiler import STORE_NAME, GeoIP, Profiler
from pwdog.signature_scan_detector import Alert, ProbeType, SignatureScanDetector
from pwdog.slow_scan_detector import SlowScanDetector
from pwdog.sockets import existing_connections
from pwdog.udp_scan_detector import UdpScanDetector

ECE_CWR = 0xC0
STATS_POLL = 5.0  # seconds between kernel-counter polls
STATS_LOG = 120  # every 120th poll (10 min) is also logged
FLAG_NAMES = ((FIN, "F"), (SYN, "S"), (RST, "R"), (PSH, "P"), (ACK, "A"), (URG, "U"))


def flag_string(flags: int) -> str:
    """tcpdump-style flag letters: 0x29 -> 'FPU' (Xmas), 0 -> '' (NULL)."""
    s = "".join(ch for bit, ch in FLAG_NAMES if flags & bit)
    return s + ("+" if flags & ECE_CWR else "")


def local_addresses(iface: str) -> set[Addr]:
    """The addresses on the monitored interface, read without privilege.

    XDP sees only inbound frames, so 'local' means 'one of the addresses this
    interface answers to': packets from these are ours, not a remote's.
    Read over rtnetlink, not an AF_INET socket: the service may not create
    IP sockets at all (ADR-0023).
    """
    try:
        return interface_addresses(iface)
    except (OSError, ValueError):
        return set()


_event_log: EventLog | None = None


def emit(record: dict[str, object]) -> None:
    """Print one record as a JSON line, and persist it through the logger (Phase 5).

    Every record leaves with a wall-clock time. Callers that decided something
    at a known instant pass it; anything else is stamped here, ONCE, so stdout
    (the journal) and the hash-chained database carry the same time. Before
    this, records without one got a time only inside the logger, so a block
    on stdout could not be lined up with the attack that caused it.
    """
    if "wall" not in record:
        record = record | {"wall": round(time.time(), 3)}
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    if _event_log is not None:
        _event_log.write(record)


def log_only(record: dict[str, object]) -> None:
    """Persist through the logger without printing (high-volume records)."""
    if _event_log is not None:
        _event_log.write(record)


def save_profiles(profiler: Profiler) -> None:
    """Persist profiles; a full disk loses profile updates, never detection."""
    try:
        profiler.save()
    except OSError as exc:
        emit({"event": "profiler_warning", "message": f"profiles not saved: {exc}"})


class Detectors:
    """Every detector, fed in a fixed order so their verdicts stay consistent."""

    def __init__(self, cfg: Config, table: FlowTable) -> None:
        self.cfg = cfg
        self.table = table
        self.signature = SignatureScanDetector(cfg.detection.signature)
        self.slow = SlowScanDetector(
            cfg.detection.slow_scan, fast_window=cfg.detection.signature.window_seconds
        )
        self.fragment = FragmentDetector(cfg.detection.fragment)
        self.app = AppDetector(cfg.detection.app)
        # Same rules, fed only payloads from kernel-verified connections. Its
        # alerts are not shown (the one above already raised them); they are
        # the evidence the enforcement gate may act on (ADR-0020 amendment).
        # A separate instance, so forged payloads can't top up a count that a
        # real request then completes.
        self.app_bound = AppDetector(cfg.detection.app)
        # UDP scans: alert-only by construction, nothing here feeds the gate.
        self.udp = UdpScanDetector(cfg.detection.udp)

    def probe(self, pkt: Packet, ts: float, ttl: int, window: int) -> list[Alert]:
        """One TCP segment, whether XDP parsed it or the fragment tracker rebuilt it."""
        flow = self.table.observe(pkt, ts)
        alerts = []
        fast = self.signature.observe(pkt, flow, ts, ttl, window)
        if fast is not None:
            alerts.append(fast)
            if fast.type != ProbeType.INVALID.value:
                self.slow.fast_alerted(pkt.src, ts)
        slow = self.slow.observe(pkt, flow, ts, ttl)
        if slow is not None:
            alerts.append(slow)
        return alerts

    def fragment_piece(self, ev: FragmentEvent) -> list[Alert]:
        alerts, res = self.fragment.observe(ev)
        if res is not None and res.probe is not None:
            for a in self.probe(res.probe, ev.ts, res.ttl, res.window):
                # The probe only exists once the pieces are put back together.
                alerts.append(dataclasses.replace(a, extra=a.extra | {"via_fragments": True}))
        return alerts

    def handshake_verified(self, src: Addr, dport: int) -> None:
        self.signature.handshake_verified(src, dport)
        self.slow.handshake_verified(src, dport)


def run(config_path: Path, loader_path: Path, packets: bool = True) -> int:
    try:
        manager = ConfigManager(config_path)
    except ConfigError as exc:
        print(f"pwdog: {exc}", file=sys.stderr)
        return 2
    cfg = manager.get_config()
    global _event_log
    try:
        _event_log = EventLog(cfg.logging)
    except (LogSetupError, OSError) as exc:
        # Fail closed: a sensor that can't keep its records shouldn't pretend to run.
        print(f"pwdog: {exc}", file=sys.stderr)
        return 2
    _event_log.prune()
    try:
        return _run(cfg, loader_path, packets, manager)
    finally:
        _event_log.close()
        _event_log = None


# Sections a reload can apply to the running sensor. Everything else is read
# once at start (it sizes tables or attaches programs) and needs a restart.
LIVE_SECTIONS = ("allowlist", "mode", "log_level", "enforcement")
SECTIONS = ("interface", "mode", "allowlist", "flow_table", "log_level", "detection",
            "logging", "profiler", "notifier", "control", "enforcement")  # fmt: skip


class Live:
    """The settings a reload may change while the sensor runs."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def reload(self, manager: ConfigManager) -> dict[str, object]:
        problems = manager.reload()
        if problems:
            raise ValueError("config not reloaded, old one kept: " + "; ".join(problems))
        new = manager.get_config()
        changed = [s for s in SECTIONS if getattr(new, s) != getattr(self.cfg, s)]
        applied = [s for s in changed if s in LIVE_SECTIONS]
        restart = [s for s in changed if s not in LIVE_SECTIONS]
        # Only the live sections are taken over; the rest of the running
        # sensor keeps the settings it started with until a restart.
        self.cfg = dataclasses.replace(
            self.cfg, **{s: getattr(new, s) for s in applied}
        )
        return {"applied": applied, "restart_needed": restart}


def _run(cfg: Config, loader_path: Path, packets: bool, manager: ConfigManager) -> int:
    local = local_addresses(cfg.interface)
    table = FlowTable(cfg.flow_table, is_local=lambda a: a in local)
    # Connections open before we started are not probes (ADR-0022): without
    # this, every restart turns busy peers into ACK/Maimon "scanners".
    seeded = 0
    started_at = time.time()
    for conn_local, lport, peer, pport in existing_connections():
        if conn_local in local and peer not in local:
            table.seed_existing(conn_local, lport, peer, pport, started_at)
            seeded += 1
    detectors = Detectors(cfg, table)
    geoip = GeoIP(cfg.profiler.geoip_city_db, cfg.profiler.geoip_asn_db)
    store = Path(cfg.logging.dir) / STORE_NAME  # the log dir is already checked 0750 and ours
    profiler = Profiler(cfg.profiler, store, geoip)
    warnings = list(geoip.warnings)
    if cfg.profiler.enabled:
        problem = profiler.load()
        if problem is not None:
            warnings.append(problem)

    def emit_alert(alert: Alert, src: Addr) -> None:
        record = alert.as_dict()
        # Alerts still fire for allowlisted sources; the allowlist only ever
        # stops enforcement (ADR-0001).
        allowlisted = src in live.cfg.allowlist
        wall = time.time()
        record["allowlisted"] = allowlisted
        counts["alerts"] += 1
        alert_types[alert.type] = alert_types.get(alert.type, 0) + 1
        record["wall"] = round(wall, 3)  # for cross-VM scoring
        prof, changes = profiler.observe(alert, wall, allowlisted)
        if prof is not None:
            record["threat_score"] = round(prof.score, 1)
            record["reputation"] = prof.reputation
            record["identity"] = prof.identity
        emit(record)
        for change in changes:
            emit(change | {"wall": record["wall"]})
        if prof is not None and gate is not None:
            for decision in gate.consider(prof, wall):
                emit(decision | {"wall": record["wall"]})

    gate: Gate | None = None

    live = Live(cfg)
    started_wall, started_mono = time.time(), time.monotonic()
    counts = {"packets": 0, "alerts": 0, "udp": 0, "unreach": 0}
    alert_types: dict[str, int] = {}
    loader_stats: dict[str, object] = {}
    # Kernel counters are polled, not fetched by `status`: the loader answers
    # asynchronously, so a status that asked for them could only ever show
    # the answer to the *previous* request (lab finding: "packets 5" next to
    # 51218 seen). Polled every STATS_POLL s, they are never older than that;
    # `status` says how old. Only every STATS_LOG-th answer, and the loader's
    # final one at exit, goes to the journal and the log.
    stats_at: float | None = None
    stats_quiet: deque[bool] = deque()  # one flag per request in flight, in order
    stop = False
    reload_requested = False

    def on_signal(signum: int, frame: FrameType | None) -> None:
        nonlocal stop, reload_requested
        if signum == signal.SIGHUP:
            reload_requested = True  # handled in the loop, not inside the signal handler
        else:
            stop = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGHUP, on_signal)

    def do_reload(who: str) -> dict[str, object]:
        try:
            result = live.reload(manager)
        except ValueError as exc:
            emit({"event": "config_reload", "by": who, "ok": False, "error": str(exc)})
            raise
        if gate is not None:
            gate.cfg = live.cfg.enforcement
        emit({"event": "config_reload", "by": who, "ok": True, **result})
        return result

    # Claim the control socket before starting the loader. It is the cheap,
    # unprivileged check that another sensor is already running; done second
    # (as first written), a duplicate sensor started the capability-holding
    # loader against the live interface and was stopped only by the kernel
    # refusing a second XDP attach (EBUSY), with a misleading error.
    control: ControlServer | None = None
    if cfg.control.enabled:
        try:
            control = ControlServer(
                Path(cfg.control.socket),
                admin_uids=cfg.control.admin_uids,
                read_uids=cfg.control.read_uids,
                max_clients=cfg.control.max_clients,
                audit=emit,
                start=False,  # started after the capability drop below
            )
        except (ControlError, OSError) as exc:
            # Fail closed, like the log: an unanswerable or hijackable control
            # socket is a configuration error, not something to run without.
            print(f"pwdog: control socket: {exc}", file=sys.stderr)
            return 2

    try:
        app = cfg.detection.app
        loader = Loader(
            loader_path,
            cfg.interface,
            tcp_ports=tuple(sorted(set(app.dns_ports) | set(app.http_ports)))
            if app.enabled
            else (),
            udp_ports=app.dns_ports if app.enabled else (),
        )
    except IngestError as exc:
        print(f"pwdog: {exc}", file=sys.stderr)
        if control is not None:
            control.close()  # don't leave a socket nobody answers
        return 1

    # As a systemd service the sensor holds the loader's three capabilities
    # (ambient, only to hand them over; ADR-0021). The loader has attached
    # and dropped its own by now (it answered "ready"), so drop ours before
    # any thread starts. Run by hand the sensor holds none: nothing to do.
    dropped: dict[str, int] | None = None
    if privdrop.holds_any():
        try:
            dropped = privdrop.drop_all()
        except privdrop.PrivDropError as exc:
            print(f"pwdog: refusing to run with capabilities: {exc}", file=sys.stderr)
            loader.close()
            if control is not None:
                control.close()
            return 1
    if control is not None:
        control.start()
    # Proof from inside the process that the unit's network sandbox holds
    # (ADR-0023). Run by hand it is False: nothing forbids IP sockets there.
    sandboxed = ip_sockets_refused()

    protected = set(local)
    if cfg.enforcement.protect_gateway_and_dns:
        protected |= default_gateways() | dns_servers()
    gate = Gate(
        cfg.enforcement,
        mode=lambda: live.cfg.mode,
        allowlisted=lambda a: a in live.cfg.allowlist,
        protected=protected,
        apply=loader.block,
        remove=loader.unblock,
        half_life=profiler.half_life,
        high_score=float(cfg.profiler.high_score),
    )
    emit(
        {
            "event": "started",
            "iface": cfg.interface,
            "xdp_mode": loader.mode,
            "egress": loader.egress,
            "mode": cfg.mode,
            "local": sorted(str(a) for a in local),
            "profiles": len(profiler.profiles),
            "geoip": geoip.source,
            "protected": sorted(str(a) for a in protected),
            "capabilities_dropped": dropped is not None,
            "ip_sockets_refused": sandboxed,
            "existing_connections": seeded,
            "uid": os.geteuid(),
        }
    )
    for warning in warnings:
        emit({"event": "profiler_warning", "message": warning})

    def handle(req: Request) -> object:
        now = time.time()
        if req.cmd == "ping":
            return {"pong": True, "version": __version__}
        if req.cmd == "status":
            return {
                "version": __version__,
                "uptime": round(time.monotonic() - started_mono, 1),
                "started": round(started_wall, 3),
                "interface": live.cfg.interface,
                "xdp_mode": loader.mode,
                "egress": loader.egress,
                "mode": live.cfg.mode,
                "local": sorted(str(a) for a in local),
                "packets": counts["packets"],
                "udp_datagrams": counts["udp"],
                "udp_unreachables": counts["unreach"],
                "alerts": counts["alerts"],
                "alert_types": dict(sorted(alert_types.items())),
                "flows": len(table),
                "profiles": len(profiler.profiles),
                "high_risk": sum(p.reputation == "high" for p in profiler.profiles.values()),
                "geoip": geoip.source,
                "ip_sockets_refused": sandboxed,
                "log_errors": _event_log.counters.errors if _event_log else 0,
                "control_refused": control.refused if control else 0,
                "loader_stats": loader_stats,
                "loader_stats_age": (
                    None if stats_at is None else round(time.monotonic() - stats_at, 1)
                ),
                "blocks_active": len(gate.blocks(now)),
                "enforcement": gate.counters
                | {"paused": gate.paused_until > now, "protected": len(protected)},
            }
        if req.cmd == "profile":
            prof = profiler.profiles.get(req.args["ip"])
            if prof is None:
                raise LookupError(f"no profile for {req.args['ip']}")
            return prof.as_dict(now, profiler.half_life)
        if req.cmd == "top":
            ranked = sorted(
                profiler.profiles.values(),
                key=lambda p: p.score_at_time(now, profiler.half_life),
                reverse=True,
            )[: req.args.get("n", 10)]
            return [
                {
                    "ip": p.ip,
                    "threat_score": round(p.score_at_time(now, profiler.half_life), 1),
                    "reputation": p.reputation,
                    "identity": p.identity,
                    "alerts": p.alerts,
                    "last_seen": p.last_seen,
                    "types": sorted(p.scan_counts),
                }
                for p in ranked
            ]
        who = f"uid {req.peer.uid} pid {req.peer.pid}"
        if req.cmd == "reload":
            return do_reload(who)
        if req.cmd == "blocks":
            return gate.blocks(now)
        if req.cmd == "block":
            ip = req.args["ip"]
            try:
                rec = gate.manual_block(ip, req.args.get("ttl"), who, now,
                                        profiler.profiles.get(ip))  # fmt: skip
            except BlockRefused as exc:
                emit({"event": "block_refused", "src": ip, "by": who, "reason": str(exc)})
                raise
            emit(rec | {"wall": round(now, 3)})
            return rec
        if req.cmd == "unblock":
            rec = gate.unblock(req.args["ip"], who, now)
            emit(rec | {"wall": round(now, 3)})
            return rec
        if req.cmd == "unblock_all":
            recs = gate.unblock_all(who, now)
            for rec in recs:
                emit(rec | {"wall": round(now, 3)})
            return {"unblocked": [r["src"] for r in recs]}
        if req.cmd == "resume":
            gate.resume()
            emit({"event": "enforcement_resumed", "by": who})
            return {"resumed": True}
        raise ValueError(f"unhandled command {req.cmd}")

    if control is not None:
        emit({"event": "control_listening", "socket": str(control.path)})
    last_expire = last_slow_expire = last_prune = last_save = time.monotonic()
    last_stats = 0.0  # first poll on the first loop pass
    stats_polls = 0
    with loader:
        try:
            for ev in loader.events(timeout=0.5):
                if stop:
                    break
                if isinstance(ev, PacketEvent):
                    counts["packets"] += 1
                    for alert in detectors.probe(ev.packet, ev.ts, ev.ttl, ev.window):
                        emit_alert(alert, ev.packet.src)
                    if not packets:
                        continue
                    flow = table.get(ev.packet)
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
                            "flow_state": flow.state.value if flow else "evicted",
                            "src_ports": src.evidence if src else 0,
                        }
                    )
                elif isinstance(ev, FragmentEvent):
                    for alert in detectors.fragment_piece(ev):
                        emit_alert(alert, ev.src)
                    if packets:
                        emit(
                            {
                                "event": "fragment",
                                "ts": round(ev.ts, 6),
                                "src": str(ev.src),
                                "dst": str(ev.dst),
                                "id": ev.frag_id,
                                "offset": ev.offset,
                                "len": ev.length,
                                "mf": ev.more,
                                "proto": ev.proto,
                                "ttl": ev.ttl,
                            }
                        )
                elif isinstance(ev, PayloadEvent):
                    if ev.dst not in local:
                        continue  # only requests addressed to this host
                    for alert in detectors.app.observe(ev):
                        emit_alert(alert, ev.src)
                    flow = table.get(flow_key(6, ev.src, ev.sport, ev.dst, ev.dport))
                    if ev.proto == 6 and flow is not None and flow.state is FlowState.VERIFIED:
                        for alert in detectors.app_bound.observe(ev):
                            # One clock read: decide and log at the same instant.
                            bound_wall = time.time()
                            prof = profiler.observe_bound(alert, bound_wall)
                            if prof is not None:
                                for decision in gate.consider(prof, bound_wall):
                                    emit(decision | {"wall": round(bound_wall, 3)})
                elif isinstance(ev, UdpEvent):
                    # Only datagrams addressed to one of OUR unicast addresses:
                    # multicast and broadcast (mDNS, SSDP, NetBIOS, DHCP) are
                    # many hosts talking to a group, not one probing us.
                    if ev.dst not in local:
                        continue
                    counts["udp"] += 1
                    udp_alert = detectors.udp.datagram(ev.src, ev.dport, ev.ts, ev.ttl, ev.length)
                    if udp_alert is not None:
                        emit_alert(udp_alert, ev.src)
                    udp_rec = {
                        "event": "udp",
                        "ts": round(ev.ts, 6),
                        "src": str(ev.src),
                        "sport": ev.sport,
                        "dst": str(ev.dst),
                        "dport": ev.dport,
                        "len": ev.length,
                        "ttl": ev.ttl,
                    }
                    if packets:
                        emit(udp_rec)
                    else:
                        log_only(udp_rec)
                elif isinstance(ev, UnreachEvent):
                    if ev.dst not in local:
                        continue
                    counts["unreach"] += 1
                    udp_alert = detectors.udp.unreachable(ev.src, ev.dport, ev.ts)
                    if udp_alert is not None:
                        emit_alert(udp_alert, ev.src)
                    unreach_rec = {
                        "event": "unreach",
                        "ts": round(ev.ts, 6),
                        "src": str(ev.src),
                        "sport": ev.sport,
                        "dst": str(ev.dst),
                        "dport": ev.dport,
                    }
                    if packets:
                        emit(unreach_rec)
                    else:
                        log_only(unreach_rec)
                elif isinstance(ev, VerifiedEvent):
                    if ev.dst not in local:  # another interface's socket: not ours to judge
                        continue
                    table.mark_verified(ev.src, ev.sport, ev.dst, ev.dport, ev.ts)
                    detectors.handshake_verified(ev.src, ev.dport)
                    verified_wall = time.time()
                    newly = profiler.handshake_verified(ev.src, verified_wall)
                    if newly is not None:  # a high-risk source just proved its address
                        for decision in gate.consider(newly, verified_wall):
                            emit(decision | {"wall": round(verified_wall, 3)})
                    verified = {
                        "event": "verified",
                        "ts": round(ev.ts, 6),
                        "src": str(ev.src),
                        "sport": ev.sport,
                        "dst": str(ev.dst),
                        "dport": ev.dport,
                    }
                    # One per inbound connection: per-connection traffic, like
                    # packets. With --alerts-only (the service) keep it off
                    # stdout = the journal, where a connection flood would hit
                    # journald's rate limit and drop the alert lines with it
                    # (Phase 10 lab finding). The logger still files it under
                    # `network` (kept only with logging.raw_events).
                    if packets:
                        emit(verified)
                    else:
                        log_only(verified)
                elif isinstance(ev, LocalEvent):
                    if ev.local not in local:
                        continue
                    table.mark_local(ev.peer, ev.pport, ev.local, ev.lport, ev.ts)
                elif isinstance(ev, ControlEvent):
                    if ev.kind == "expired" and isinstance(ev.data.get("addr"), str):
                        gate.expired(ev.data["addr"])
                    quiet = False
                    if ev.kind == "stats":
                        loader_stats.clear()
                        loader_stats.update({k: v for k, v in ev.data.items() if k != "kind"})
                        stats_at = time.monotonic()
                        # An unrequested answer (the loader's final report) is never quiet.
                        quiet = stats_quiet.popleft() if stats_quiet else False
                    if not quiet:
                        emit(
                            {
                                "event": f"loader_{ev.kind}",
                                **{k: v for k, v in ev.data.items() if k != "kind"},
                            }
                        )
                if control is not None:
                    control.serve_pending(handle)
                if reload_requested:
                    reload_requested = False
                    try:
                        do_reload("SIGHUP")
                    except ValueError:
                        pass  # reported by do_reload; the old config stays
                now = time.monotonic()
                if now - last_stats >= STATS_POLL and len(stats_quiet) < 4:
                    stats_polls += 1
                    stats_quiet.append(stats_polls % STATS_LOG != 0)
                    loader.request_stats()
                    last_stats = now
                if now - last_expire >= 1.0:
                    table.expire(now)
                    if _event_log is not None:
                        _event_log.flush()
                    detectors.fragment.expire(now)
                    last_expire = now
                if now - last_prune >= 3600.0 and _event_log is not None:
                    _event_log.prune()
                    last_prune = now
                if now - last_save >= cfg.profiler.save_seconds:
                    for change in profiler.decay(time.time()):
                        emit(change)
                    save_profiles(profiler)
                    last_save = now
                if now - last_slow_expire >= 60.0:
                    detectors.slow.expire(now)
                    detectors.udp.expire(now)
                    last_slow_expire = now
        except IngestError as exc:
            if not stop:  # Ctrl+C reaches the loader too; its exit is expected then
                print(f"pwdog: {exc}", file=sys.stderr)
                save_profiles(profiler)
                if control is not None:
                    control.close()
                return 1
    save_profiles(profiler)
    geoip.close()
    if control is not None:
        control.close()
    emit(
        {
            "event": "stopped",
            "flows": len(table),
            "flow_evictions": dict(table.counters.flow_evictions),
            "source_evictions": table.counters.source_evictions,
            "fragment_evictions": detectors.fragment.reassembler.evicted,
            "log_errors": _event_log.counters.errors if _event_log else 0,
            "profiles": len(profiler.profiles),
            "profile_evictions": profiler.evicted,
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
