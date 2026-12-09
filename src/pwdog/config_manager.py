"""Load, validate and live-reload the PortWatchdog configuration (schema v1).

Design (ADR-0006): configuration errors fail closed.

* At startup, a missing, unreadable or invalid file stops the sensor with a
  list of every problem. v1 instead fell back to built-in defaults and even
  overwrote the admin's file with them, which silently dropped the allowlist
  and could get the gateway blocked.
* On live reload, a bad file is rejected and the last good snapshot stays in
  force; the errors are returned so they can be logged.

The file is root-owned input to a process that holds network capabilities,
so parsing is strict: unknown keys, duplicate keys, NaN/Infinity, booleans
where numbers belong, world-writable files and files over 1 MiB are refused.
"""

from __future__ import annotations

import json
import os
import re
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pwdog.netset import NetSet, NetSetError

DEFAULT_PATH = Path("/etc/portwatchdog/config.json")
MAX_BYTES = 1 << 20  # 1 MiB
SCHEMA_VERSION = 1
MODES = ("alert_only", "enforce")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}")

# name -> (default, minimum, maximum)
FLOW_TABLE_LIMITS: dict[str, tuple[int, int, int]] = {
    "max_flows": (65536, 64, 4_194_304),
    "max_sources": (16384, 64, 1_048_576),
    "pre_handshake_timeout": (30, 1, 3600),
    "unverified_timeout": (120, 1, 86400),
    "verified_timeout": (600, 1, 86400),
    "source_timeout": (3600, 1, 7 * 86400),
}


# detection.signature: name -> (default, minimum, maximum)
SIGNATURE_LIMITS: dict[str, tuple[int, int, int]] = {
    "port_threshold": (10, 2, 65535),
    "window_seconds": (60, 1, 86400),
    "cooldown_seconds": (300, 1, 86400),
    "max_sources": (16384, 64, 1_048_576),
}

# detection.slow_scan (Phase 3, ADR-0013)
SLOW_SCAN_LIMITS: dict[str, tuple[int, int, int]] = {
    "port_threshold": (8, 2, 65535),
    "window_seconds": (3600, 60, 7 * 86400),
    "cooldown_seconds": (3600, 1, 7 * 86400),
    "max_sources": (16384, 64, 1_048_576),
}

# detection.fragment (Phase 3, ADR-0014)
FRAGMENT_LIMITS: dict[str, tuple[int, int, int]] = {
    "timeout_seconds": (30, 1, 120),
    "max_datagrams": (8192, 64, 1_048_576),
    "cooldown_seconds": (300, 1, 86400),
    "max_sources": (16384, 64, 1_048_576),
}

# detection.udp (ADR-0024). Same shape as signature + slow_scan, one section:
# UDP has one probe type, so fast and slow live in one detector.
UDP_LIMITS: dict[str, tuple[int, int, int]] = {
    "port_threshold": (10, 2, 65535),
    "window_seconds": (60, 1, 86400),
    "cooldown_seconds": (300, 1, 86400),
    "slow_port_threshold": (8, 2, 65535),
    "slow_window_seconds": (3600, 60, 7 * 86400),
    "max_sources": (16384, 64, 1_048_576),
}

# detection.app (Phase 4, ADR-0015); port lists are validated separately
APP_LIMITS: dict[str, tuple[int, int, int]] = {
    "path_sweep_threshold": (40, 5, 100_000),
    "path_sweep_window": (60, 1, 3600),
    "recon_path_threshold": (3, 1, 1000),
    "cooldown_seconds": (300, 1, 86400),
    "max_sources": (16384, 64, 1_048_576),
}
APP_PORT_LISTS: dict[str, tuple[int, ...]] = {
    "dns_ports": (53,),
    "http_ports": (80, 8080),
}
MAX_APP_PORTS = 16


class ConfigError(Exception):
    """The configuration is invalid. `problems` lists every issue found."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("invalid configuration:\n  - " + "\n  - ".join(problems))


@dataclass(frozen=True)
class FlowTableConfig:
    max_flows: int = 65536
    max_sources: int = 16384
    pre_handshake_timeout: int = 30
    unverified_timeout: int = 120
    verified_timeout: int = 600
    source_timeout: int = 3600


@dataclass(frozen=True)
class SignatureConfig:
    enabled: bool = True
    port_threshold: int = 10
    window_seconds: int = 60
    cooldown_seconds: int = 300
    max_sources: int = 16384


@dataclass(frozen=True)
class SlowScanConfig:
    enabled: bool = True
    port_threshold: int = 8
    window_seconds: int = 3600
    cooldown_seconds: int = 3600
    max_sources: int = 16384


@dataclass(frozen=True)
class FragmentConfig:
    enabled: bool = True
    timeout_seconds: int = 30
    max_datagrams: int = 8192
    cooldown_seconds: int = 300
    max_sources: int = 16384


@dataclass(frozen=True)
class UdpConfig:
    enabled: bool = True
    port_threshold: int = 10
    window_seconds: int = 60
    cooldown_seconds: int = 300
    slow_port_threshold: int = 8
    slow_window_seconds: int = 3600
    max_sources: int = 16384


@dataclass(frozen=True)
class AppConfig:
    enabled: bool = True
    dns_ports: tuple[int, ...] = (53,)
    http_ports: tuple[int, ...] = (80, 8080)
    path_sweep_threshold: int = 40
    path_sweep_window: int = 60
    recon_path_threshold: int = 3
    cooldown_seconds: int = 300
    max_sources: int = 16384


@dataclass(frozen=True)
class DetectionConfig:
    signature: SignatureConfig = SignatureConfig()
    slow_scan: SlowScanConfig = SlowScanConfig()
    fragment: FragmentConfig = FragmentConfig()
    app: AppConfig = AppConfig()
    udp: UdpConfig = UdpConfig()


# logging: name -> (default, minimum, maximum)   (Phase 5, ADR-0016)
LOGGING_LIMITS: dict[str, tuple[int, int, int]] = {
    "max_bytes": (10 * 1024 * 1024, 64 * 1024, 1024 * 1024 * 1024),
    "backups": (5, 1, 100),
    "retention_days": (30, 1, 3650),
}


@dataclass(frozen=True)
class LoggingConfig:
    dir: str = "logs"  # relative paths are relative to the sensor's working directory
    max_bytes: int = 10 * 1024 * 1024
    backups: int = 5
    retention_days: int = 30
    raw_events: bool = False  # also log every packet/fragment to network_logs.log


# profiler: name -> (default, minimum, maximum)   (Phase 6, ADR-0017)
PROFILER_LIMITS: dict[str, tuple[int, int, int]] = {
    "max_profiles": (10000, 64, 1_000_000),
    "history": (50, 1, 1000),
    "half_life_hours": (24, 1, 720),
    "medium_score": (30, 1, 100),
    "high_score": (70, 1, 100),
    "save_seconds": (10, 1, 3600),
}
PROFILER_PATHS = ("geoip_city_db", "geoip_asn_db")


@dataclass(frozen=True)
class ProfilerConfig:
    enabled: bool = True
    max_profiles: int = 10000
    history: int = 50  # newest alerts kept per profile
    half_life_hours: int = 24  # threat score halves after this long without new alerts
    medium_score: int = 30
    high_score: int = 70
    save_seconds: int = 10
    # Offline GeoIP databases (MMDB). Empty = no geolocation. Relative paths are
    # relative to the sensor's working directory, like logging.dir.
    geoip_city_db: str = ""
    geoip_asn_db: str = ""


# enforcement: name -> (default, minimum, maximum)   (Phase 9, ADR-0020)
ENFORCEMENT_LIMITS: dict[str, tuple[int, int, int]] = {
    "base_ttl": (600, 10, 86400),
    "max_ttl": (86400, 10, 86400),  # the loader refuses anything longer
    "max_blocks": (4096, 1, 65536),  # the kernel blocklist holds 65536
    "max_blocks_per_minute": (20, 1, 1000),
}


@dataclass(frozen=True)
class EnforcementConfig:
    base_ttl: int = 600  # first block; doubles per repeat offence
    max_ttl: int = 86400
    max_blocks: int = 4096
    max_blocks_per_minute: int = 20  # automatic blocks; more pauses automation
    protect_gateway_and_dns: bool = True  # never block the default gateway or resolvers


@dataclass(frozen=True)
class ControlConfig:
    """Phase 8, ADR-0019: the Unix socket the CLI talks to."""

    enabled: bool = True
    socket: str = "run/pwdog.sock"  # relative to the working directory, like logging.dir
    admin_uids: tuple[int, ...] = ()  # besides root and the sensor's own uid
    read_uids: tuple[int, ...] = ()
    max_clients: int = 16


# notifier: name -> (default, minimum, maximum)   (Phase 7, ADR-0018)
NOTIFIER_LIMITS: dict[str, tuple[int, int, int]] = {
    "source_cooldown": (60, 1, 86400),
    "max_per_minute": (6, 1, 120),
    "expire_ms": (10000, 0, 120000),
    "poll_ms": (1000, 100, 60000),
}
SEVERITIES = ("low", "medium", "high")


@dataclass(frozen=True)
class NotifierConfig:
    enabled: bool = True
    min_severity: str = "medium"  # alerts below this never pop up (reputation changes do)
    source_cooldown: int = 60  # seconds between alert pop-ups for one source
    max_per_minute: int = 6  # all pop-ups together
    expire_ms: int = 10000
    poll_ms: int = 1000
    sound: bool = True  # high severity only
    sound_file: str = "/usr/share/sounds/freedesktop/stereo/dialog-warning.oga"


@dataclass(frozen=True)
class Config:
    """One validated, immutable configuration snapshot."""

    version: int
    interface: str
    mode: str = "alert_only"
    allowlist: NetSet = NetSet()
    flow_table: FlowTableConfig = FlowTableConfig()
    log_level: str = "INFO"
    detection: DetectionConfig = DetectionConfig()
    logging: LoggingConfig = LoggingConfig()
    profiler: ProfilerConfig = ProfilerConfig()
    notifier: NotifierConfig = NotifierConfig()
    control: ControlConfig = ControlConfig()
    enforcement: EnforcementConfig = EnforcementConfig()

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"


# --------------------------------------------------------------------------- parsing


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # json.loads keeps the LAST duplicate silently; two "mode" keys would make
    # the file mean something different from what a reviewer reads first.
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen[key] = value
    return seen


def _reject_constant(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def _is_int(value: Any) -> bool:
    # bool is a subclass of int in Python: `"max_flows": true` would become 1.
    return isinstance(value, int) and not isinstance(value, bool)


def parse_config(text: str) -> Config:
    """Validate JSON text against schema v1. Raises ConfigError listing every problem."""
    try:
        raw = json.loads(
            text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant
        )
    except ValueError as exc:  # JSONDecodeError is a ValueError
        raise ConfigError([f"not valid JSON: {exc}"]) from None
    if not isinstance(raw, dict):
        raise ConfigError(["top level must be a JSON object"])

    problems: list[str] = []
    known = {
        "version", "interface", "mode", "allowlist", "flow_table", "log_level", "detection",
        "logging", "profiler", "notifier", "control", "enforcement",
    }  # fmt: skip
    for key in sorted(set(raw) - known):
        problems.append(f"unknown key {key!r}")  # catches typos like "allow_list"

    version = raw.get("version")
    if version is None:
        problems.append("missing required key 'version'")
    elif not _is_int(version) or version != SCHEMA_VERSION:
        problems.append(f"'version' must be {SCHEMA_VERSION}, got {version!r}")

    interface = raw.get("interface")
    if interface is None:
        problems.append("missing required key 'interface'")
    elif not isinstance(interface, str) or not IFACE_RE.fullmatch(interface):
        problems.append(f"'interface' is not a valid interface name: {interface!r}")

    mode = raw.get("mode", "alert_only")
    if mode not in MODES:
        problems.append(f"'mode' must be one of {MODES}, got {mode!r}")

    log_level = raw.get("log_level", "INFO")
    if log_level not in LOG_LEVELS:
        problems.append(f"'log_level' must be one of {LOG_LEVELS}, got {log_level!r}")

    allowlist = NetSet()
    raw_allow = raw.get("allowlist", [])
    if not isinstance(raw_allow, list):
        problems.append("'allowlist' must be a list of CIDR strings")
    else:
        try:
            allowlist = NetSet.parse(raw_allow)
        except NetSetError as exc:
            problems.append(f"'allowlist': {exc}")

    flow_table = FlowTableConfig()
    raw_ft = raw.get("flow_table", {})
    if not isinstance(raw_ft, dict):
        problems.append("'flow_table' must be an object")
    else:
        values: dict[str, int] = {}
        for key in sorted(set(raw_ft) - set(FLOW_TABLE_LIMITS)):
            problems.append(f"unknown key 'flow_table.{key}'")
        for key, (default, lo, hi) in FLOW_TABLE_LIMITS.items():
            value = raw_ft.get(key, default)
            if not _is_int(value):
                problems.append(f"'flow_table.{key}' must be an integer, got {value!r}")
            elif not lo <= value <= hi:
                problems.append(f"'flow_table.{key}' must be between {lo} and {hi}, got {value}")
            else:
                values[key] = value
        if len(values) == len(FLOW_TABLE_LIMITS):
            flow_table = FlowTableConfig(**values)
            # A flow must not outlive its own promotion: a half-open flow that
            # lives longer than a verified one would invert the eviction tiers.
            if not (
                flow_table.pre_handshake_timeout
                <= flow_table.unverified_timeout
                <= flow_table.verified_timeout
            ):
                problems.append(
                    "flow_table timeouts must satisfy "
                    "pre_handshake_timeout <= unverified_timeout <= verified_timeout"
                )

    detection = _parse_detection(raw.get("detection", {}), problems)
    logging_cfg = _parse_logging(raw.get("logging", {}), problems)
    profiler = _parse_profiler(raw.get("profiler", {}), problems)
    notifier = _parse_notifier(raw.get("notifier", {}), problems)
    control = _parse_control(raw.get("control", {}), problems)
    enforcement = _parse_enforcement(raw.get("enforcement", {}), problems)

    if problems:
        raise ConfigError(problems)
    return Config(
        version=int(version),
        interface=str(interface),
        mode=mode,
        allowlist=allowlist,
        flow_table=flow_table,
        log_level=log_level,
        detection=detection,
        logging=logging_cfg,
        profiler=profiler,
        notifier=notifier,
        control=control,
        enforcement=enforcement,
    )


def _parse_profiler(raw: Any, problems: list[str]) -> ProfilerConfig:
    if not isinstance(raw, dict):
        problems.append("'profiler' must be an object")
        return ProfilerConfig()
    before = len(problems)
    for key in sorted(set(raw) - set(PROFILER_LIMITS) - set(PROFILER_PATHS) - {"enabled"}):
        problems.append(f"unknown key 'profiler.{key}'")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append(f"'profiler.enabled' must be true or false, got {enabled!r}")
    values: dict[str, Any] = {"enabled": enabled}
    for key in PROFILER_PATHS:
        path = raw.get(key, "")
        if not isinstance(path, str) or len(path) > 4096 or "\0" in path:
            problems.append(f"'profiler.{key}' must be a path or \"\", got {path!r}")
        else:
            values[key] = path
    for key, (default, lo, hi) in PROFILER_LIMITS.items():
        value = raw.get(key, default)
        if not _is_int(value):
            problems.append(f"'profiler.{key}' must be an integer, got {value!r}")
        elif not lo <= value <= hi:
            problems.append(f"'profiler.{key}' must be between {lo} and {hi}, got {value}")
        else:
            values[key] = value
    if len(problems) != before:
        return ProfilerConfig()
    if values["medium_score"] >= values["high_score"]:
        problems.append("profiler.medium_score must be below profiler.high_score")
        return ProfilerConfig()
    return ProfilerConfig(**values)


def _parse_enforcement(raw: Any, problems: list[str]) -> EnforcementConfig:
    if not isinstance(raw, dict):
        problems.append("'enforcement' must be an object")
        return EnforcementConfig()
    before = len(problems)
    for key in sorted(set(raw) - set(ENFORCEMENT_LIMITS) - {"protect_gateway_and_dns"}):
        problems.append(f"unknown key 'enforcement.{key}'")
    protect = raw.get("protect_gateway_and_dns", True)
    if not isinstance(protect, bool):
        problems.append(f"'enforcement.protect_gateway_and_dns' must be true or false, "
                        f"got {protect!r}")  # fmt: skip
    values: dict[str, Any] = {"protect_gateway_and_dns": protect}
    for key, (default, lo, hi) in ENFORCEMENT_LIMITS.items():
        value = raw.get(key, default)
        if not _is_int(value):
            problems.append(f"'enforcement.{key}' must be an integer, got {value!r}")
        elif not lo <= value <= hi:
            problems.append(f"'enforcement.{key}' must be between {lo} and {hi}, got {value}")
        else:
            values[key] = value
    if len(problems) != before:
        return EnforcementConfig()
    if values["base_ttl"] > values["max_ttl"]:
        problems.append("enforcement.base_ttl must not exceed enforcement.max_ttl")
        return EnforcementConfig()
    return EnforcementConfig(**values)


def _parse_control(raw: Any, problems: list[str]) -> ControlConfig:
    if not isinstance(raw, dict):
        problems.append("'control' must be an object")
        return ControlConfig()
    before = len(problems)
    for key in sorted(set(raw) - {"enabled", "socket", "admin_uids", "read_uids", "max_clients"}):
        problems.append(f"unknown key 'control.{key}'")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append(f"'control.enabled' must be true or false, got {enabled!r}")
    path = raw.get("socket", ControlConfig.socket)
    if not isinstance(path, str) or not path or len(path) > 100 or "\0" in path:
        problems.append(f"'control.socket' must be a path of at most 100 bytes, got {path!r}")
    uids: dict[str, tuple[int, ...]] = {}
    for key in ("admin_uids", "read_uids"):
        value = raw.get(key, [])
        if (
            not isinstance(value, list)
            or len(value) > 64
            or not all(_is_int(u) and 0 <= u < 2**32 - 1 for u in value)
        ):
            problems.append(f"'control.{key}' must be a list of uids, got {value!r}")
        else:
            uids[key] = tuple(value)
    clients = raw.get("max_clients", 16)
    if not _is_int(clients) or not 1 <= clients <= 256:
        problems.append(f"'control.max_clients' must be between 1 and 256, got {clients!r}")
    if len(problems) != before:
        return ControlConfig()
    return ControlConfig(enabled=enabled, socket=path, max_clients=clients, **uids)


def _parse_notifier(raw: Any, problems: list[str]) -> NotifierConfig:
    if not isinstance(raw, dict):
        problems.append("'notifier' must be an object")
        return NotifierConfig()
    before = len(problems)
    extra = {"enabled", "sound", "min_severity", "sound_file"}
    for key in sorted(set(raw) - set(NOTIFIER_LIMITS) - extra):
        problems.append(f"unknown key 'notifier.{key}'")
    values: dict[str, Any] = {}
    for key in ("enabled", "sound"):
        value = raw.get(key, True)
        if not isinstance(value, bool):
            problems.append(f"'notifier.{key}' must be true or false, got {value!r}")
        values[key] = value
    severity = raw.get("min_severity", "medium")
    if severity not in SEVERITIES:
        problems.append(f"'notifier.min_severity' must be one of {SEVERITIES}, got {severity!r}")
    values["min_severity"] = severity
    sound_file = raw.get("sound_file", NotifierConfig.sound_file)
    if (
        not isinstance(sound_file, str)
        or not sound_file
        or len(sound_file) > 4096
        or "\0" in sound_file
    ):
        problems.append(f"'notifier.sound_file' must be a path, got {sound_file!r}")
    values["sound_file"] = sound_file
    for key, (default, lo, hi) in NOTIFIER_LIMITS.items():
        value = raw.get(key, default)
        if not _is_int(value):
            problems.append(f"'notifier.{key}' must be an integer, got {value!r}")
        elif not lo <= value <= hi:
            problems.append(f"'notifier.{key}' must be between {lo} and {hi}, got {value}")
        else:
            values[key] = value
    if len(problems) != before:
        return NotifierConfig()
    return NotifierConfig(**values)


def _parse_logging(raw: Any, problems: list[str]) -> LoggingConfig:
    if not isinstance(raw, dict):
        problems.append("'logging' must be an object")
        return LoggingConfig()
    before = len(problems)
    for key in sorted(set(raw) - set(LOGGING_LIMITS) - {"dir", "raw_events"}):
        problems.append(f"unknown key 'logging.{key}'")
    directory = raw.get("dir", "logs")
    if (
        not isinstance(directory, str)
        or not directory
        or len(directory) > 4096
        or "\0" in directory
    ):
        problems.append(f"'logging.dir' must be a non-empty path, got {directory!r}")
    raw_events = raw.get("raw_events", False)
    if not isinstance(raw_events, bool):
        problems.append(f"'logging.raw_events' must be true or false, got {raw_events!r}")
    values: dict[str, Any] = {}
    for key, (default, lo, hi) in LOGGING_LIMITS.items():
        value = raw.get(key, default)
        if not _is_int(value):
            problems.append(f"'logging.{key}' must be an integer, got {value!r}")
        elif not lo <= value <= hi:
            problems.append(f"'logging.{key}' must be between {lo} and {hi}, got {value}")
        else:
            values[key] = value
    if len(problems) != before:
        return LoggingConfig()
    return LoggingConfig(dir=directory, raw_events=raw_events, **values)


_SECTIONS: dict[str, tuple[type, dict[str, tuple[int, int, int]]]] = {
    "signature": (SignatureConfig, SIGNATURE_LIMITS),
    "slow_scan": (SlowScanConfig, SLOW_SCAN_LIMITS),
    "fragment": (FragmentConfig, FRAGMENT_LIMITS),
    "app": (AppConfig, APP_LIMITS),
    "udp": (UdpConfig, UDP_LIMITS),
}


def _parse_detection(raw: Any, problems: list[str]) -> DetectionConfig:
    if not isinstance(raw, dict):
        problems.append("'detection' must be an object")
        return DetectionConfig()
    for key in sorted(set(raw) - set(_SECTIONS)):
        problems.append(f"unknown key 'detection.{key}'")
    parsed: dict[str, Any] = {}
    for name, (cls, limits) in _SECTIONS.items():
        section = _parse_section(name, raw.get(name, {}), limits, problems)
        if section is not None:
            parsed[name] = cls(**section)
    return DetectionConfig(**parsed)


def _parse_section(
    name: str, sec: Any, limits: dict[str, tuple[int, int, int]], problems: list[str]
) -> dict[str, Any] | None:
    """Validate one detection.<name> object; None if anything in it is wrong."""
    where = f"detection.{name}"
    if not isinstance(sec, dict):
        problems.append(f"'{where}' must be an object")
        return None
    before = len(problems)
    lists = APP_PORT_LISTS if name == "app" else {}
    for key in sorted(set(sec) - set(limits) - set(lists) - {"enabled"}):
        problems.append(f"unknown key '{where}.{key}'")
    enabled = sec.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.append(f"'{where}.enabled' must be true or false, got {enabled!r}")
    values: dict[str, Any] = {"enabled": enabled}
    for key, (default, lo, hi) in limits.items():
        value = sec.get(key, default)
        if not _is_int(value):
            problems.append(f"'{where}.{key}' must be an integer, got {value!r}")
        elif not lo <= value <= hi:
            problems.append(f"'{where}.{key}' must be between {lo} and {hi}, got {value}")
        else:
            values[key] = value
    for key, default in lists.items():
        ports = sec.get(key, list(default))
        if (
            not isinstance(ports, list)
            or len(ports) > MAX_APP_PORTS
            or not all(_is_int(p) and 1 <= p <= 65535 for p in ports)
            or len(set(ports)) != len(ports)
        ):
            problems.append(
                f"'{where}.{key}' must be a list of up to {MAX_APP_PORTS} distinct "
                f"ports 1..65535, got {ports!r}"
            )
        else:
            values[key] = tuple(ports)
    if (
        name == "udp"
        and len(problems) == before
        and values["slow_window_seconds"] <= values["window_seconds"]
    ):
        # The slow ledger exists to see what the fast window can't.
        problems.append("'detection.udp.slow_window_seconds' must be longer than 'window_seconds'")
    return None if len(problems) != before else values


def read_config_file(path: Path) -> str:
    """Read the config file safely: regular file, not world-writable, at most 1 MiB.

    The checks run on the open file descriptor (fstat), not the path, so the
    file can't be swapped between the check and the read (TOCTOU).
    """
    # O_NONBLOCK: opening a FIFO planted at the path must not hang startup.
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ConfigError([f"cannot open {path}: {exc.strerror}"]) from None
    try:
        st = os.fstat(fd)
        problems = []
        if not stat.S_ISREG(st.st_mode):
            problems.append(f"{path} is not a regular file")
        elif st.st_mode & stat.S_IWOTH:
            # Anyone on the box could rewrite the allowlist or switch to enforce.
            problems.append(f"{path} is world-writable (chmod o-w {path})")
        if problems:
            raise ConfigError(problems)
        chunks = []
        remaining = MAX_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise ConfigError([f"{path} is larger than {MAX_BYTES} bytes"])
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError([f"{path} is not valid UTF-8"]) from None


def load_config(path: Path | str = DEFAULT_PATH) -> Config:
    """Read and validate a config file. Raises ConfigError (fail closed)."""
    return parse_config(read_config_file(Path(path)))


class ConfigManager:
    """Holds the current config snapshot and reloads it without ever going invalid."""

    def __init__(self, path: Path | str = DEFAULT_PATH) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._config = load_config(self.path)  # startup: errors propagate, sensor stops

    def get_config(self) -> Config:
        """The current snapshot. Callers keep a reference for one unit of work,
        so a reload mid-packet can't give them half-old, half-new settings."""
        return self._config

    def reload(self) -> list[str]:
        """Re-read the file. Returns [] on success, or the problems (old config kept)."""
        try:
            new = load_config(self.path)
        except ConfigError as exc:
            return exc.problems
        with self._lock:
            self._config = new
        return []
