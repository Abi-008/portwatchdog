"""ConfigManager: fail closed at startup, keep last good on reload (ADR-0006)."""

import json
import os
from pathlib import Path

import pytest

from pwdog.config_manager import (
    MAX_BYTES,
    ConfigError,
    ConfigManager,
    load_config,
    parse_config,
)

REPO_CONFIG = Path(__file__).resolve().parents[1] / "config" / "config.json"
MINIMAL = {"version": 1, "interface": "ens37"}


def write(tmp_path: Path, data: object, mode: int = 0o644) -> Path:
    p = tmp_path / "config.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    os.chmod(p, mode)
    return p


def problems_of(text: str) -> list[str]:
    with pytest.raises(ConfigError) as exc:
        parse_config(text)
    return exc.value.problems


def test_shipped_example_config_is_valid() -> None:
    cfg = load_config(REPO_CONFIG)
    assert cfg.interface == "ens160"
    assert cfg.mode == "alert_only" and not cfg.enforcing
    assert "10.10.10.1" in cfg.allowlist


def test_minimal_config_gets_safe_defaults() -> None:
    cfg = parse_config(json.dumps(MINIMAL))
    assert cfg.mode == "alert_only"  # enforcement must be switched on explicitly
    assert cfg.flow_table.max_flows == 65536
    assert len(cfg.allowlist) == 0


def test_every_problem_is_listed_at_once() -> None:
    bad = {"interface": "../etc", "mode": "block_everything", "alow_list": []}
    probs = problems_of(json.dumps(bad))
    joined = "\n".join(probs)
    assert "missing required key 'version'" in joined
    assert "interface" in joined
    assert "mode" in joined
    assert "unknown key 'alow_list'" in joined


def test_duplicate_keys_rejected() -> None:
    text = '{"version": 1, "interface": "ens37", "mode": "alert_only", "mode": "enforce"}'
    probs = problems_of(text)
    assert "duplicate key 'mode'" in probs[0]


@pytest.mark.parametrize("const", ["NaN", "Infinity", "-Infinity"])
def test_nan_and_infinity_rejected(const: str) -> None:
    text = '{"version": 1, "interface": "ens37", "flow_table": {"max_flows": CONST}}'
    text = text.replace("CONST", const)
    assert "not valid JSON" in problems_of(text)[0]


def test_bool_is_not_an_int() -> None:
    cfg = dict(MINIMAL, flow_table={"max_flows": True})
    assert "must be an integer" in problems_of(json.dumps(cfg))[0]


def test_version_true_is_not_version_1() -> None:
    # True == 1 in Python; the schema check must not be fooled.
    assert "'version' must be 1" in problems_of(json.dumps(dict(MINIMAL, version=True)))[0]


def test_out_of_range_and_unknown_flow_table_keys() -> None:
    cfg = dict(MINIMAL, flow_table={"max_flows": 1, "max_flowz": 5})
    joined = "\n".join(problems_of(json.dumps(cfg)))
    assert "between" in joined and "flow_table.max_flowz" in joined


def test_timeout_ordering_enforced() -> None:
    cfg = dict(MINIMAL, flow_table={"pre_handshake_timeout": 500, "unverified_timeout": 120})
    assert "pre_handshake_timeout <= unverified_timeout" in problems_of(json.dumps(cfg))[0]


def test_broad_allowlist_rejected() -> None:
    cfg = dict(MINIMAL, allowlist=["0.0.0.0/0"])
    assert "allowlist" in problems_of(json.dumps(cfg))[0]


def test_world_writable_file_rejected(tmp_path: Path) -> None:
    p = write(tmp_path, MINIMAL, mode=0o666)
    with pytest.raises(ConfigError, match="world-writable"):
        load_config(p)


def test_oversized_file_rejected(tmp_path: Path) -> None:
    p = write(tmp_path, " " * (MAX_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than"):
        load_config(p)


def test_missing_file_fails_closed(tmp_path: Path) -> None:
    # v1 silently used defaults here (and wrote them over the admin's file).
    with pytest.raises(ConfigError, match="cannot open"):
        ConfigManager(tmp_path / "nope.json")


def test_directory_is_not_a_config(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not a regular file"):
        load_config(tmp_path)


def test_fifo_does_not_hang_startup(tmp_path: Path) -> None:
    fifo = tmp_path / "config.json"
    os.mkfifo(fifo)
    with pytest.raises(ConfigError, match="not a regular file"):
        load_config(fifo)


def test_reload_keeps_last_good_snapshot(tmp_path: Path) -> None:
    p = write(tmp_path, MINIMAL)
    mgr = ConfigManager(p)
    before = mgr.get_config()

    p.write_text("{ broken")
    problems = mgr.reload()
    assert problems and "not valid JSON" in problems[0]
    assert mgr.get_config() is before  # still running on the last good config

    p.write_text(json.dumps(dict(MINIMAL, mode="enforce")))
    assert mgr.reload() == []
    assert mgr.get_config().enforcing


def test_snapshot_is_immutable() -> None:
    cfg = parse_config(json.dumps(MINIMAL))
    with pytest.raises(AttributeError):
        cfg.mode = "enforce"  # type: ignore[misc]


def test_detection_defaults_and_overrides() -> None:
    cfg = parse_config(json.dumps(MINIMAL))
    assert cfg.detection.signature.enabled and cfg.detection.signature.port_threshold == 10
    cfg = parse_config(json.dumps(dict(MINIMAL, detection={"signature": {"port_threshold": 25}})))
    assert cfg.detection.signature.port_threshold == 25
    assert cfg.detection.slow_scan.port_threshold == 8
    assert cfg.detection.slow_scan.window_seconds == 3600
    assert cfg.detection.fragment.timeout_seconds == 30
    assert cfg.detection.app.dns_ports == (53,) and cfg.detection.app.http_ports == (80, 8080)
    assert cfg.logging.dir == "logs" and cfg.logging.retention_days == 30


@pytest.mark.parametrize(
    "logging,msg",
    [
        ({"dir": ""}, "logging.dir"),
        ({"dir": 5}, "logging.dir"),
        ({"max_bytes": 10}, "logging.max_bytes"),
        ({"backups": 0}, "logging.backups"),
        ({"raw_events": "yes"}, "logging.raw_events"),
        ({"rotate": True}, "logging.rotate"),
        ([], "'logging' must be an object"),
    ],
)
def test_logging_validation(logging: object, msg: str) -> None:
    assert msg in "\n".join(problems_of(json.dumps(dict(MINIMAL, logging=logging))))


@pytest.mark.parametrize(
    "detection,msg",
    [
        ({"signature": {"port_threshold": 1}}, "between"),
        ({"signature": {"enabled": "yes"}}, "true or false"),
        ({"signature": {"treshold": 5}}, "detection.signature.treshold"),
        ({"behavioral": {}}, "detection.behavioral"),
        ({"slow_scan": {"window_seconds": 10}}, "detection.slow_scan.window_seconds"),
        ({"fragment": {"timeout_seconds": 0}}, "detection.fragment.timeout_seconds"),
        ({"fragment": {"enabled": 1}}, "detection.fragment.enabled"),
        ({"slow_scan": []}, "'detection.slow_scan' must be an object"),
        ({"app": {"http_ports": [80, 80]}}, "detection.app.http_ports"),
        ({"app": {"dns_ports": [0]}}, "detection.app.dns_ports"),
        ({"app": {"dns_ports": "53"}}, "detection.app.dns_ports"),
        ({"app": {"http_ports": list(range(1, 20))}}, "detection.app.http_ports"),
        ([], "must be an object"),
    ],
)
def test_detection_validation(detection: object, msg: str) -> None:
    assert msg in "\n".join(problems_of(json.dumps(dict(MINIMAL, detection=detection))))


def test_profiler_defaults_and_shipped_geoip_paths() -> None:
    cfg = parse_config(json.dumps({"version": 1, "interface": "eth0"}))
    assert cfg.profiler.enabled and cfg.profiler.half_life_hours == 24
    assert cfg.profiler.geoip_city_db == ""  # no GeoIP unless configured


@pytest.mark.parametrize(
    "profiler,msg",
    [
        ({"half_life_hours": 0}, "profiler.half_life_hours"),
        ({"max_profiles": True}, "profiler.max_profiles"),
        ({"geoip_city_db": 5}, "profiler.geoip_city_db"),
        ({"medium_score": 80, "high_score": 70}, "below profiler.high_score"),
        ({"ipinfo_token": "x"}, "profiler.ipinfo_token"),
        ([], "'profiler' must be an object"),
    ],
)
def test_profiler_validation(profiler: object, msg: str) -> None:
    probs = problems_of(json.dumps({"version": 1, "interface": "eth0", "profiler": profiler}))
    assert any(msg in p for p in probs), probs


@pytest.mark.parametrize(
    "notifier,msg",
    [
        ({"min_severity": "critical"}, "notifier.min_severity"),
        ({"max_per_minute": 0}, "notifier.max_per_minute"),
        ({"poll_ms": 10}, "notifier.poll_ms"),
        ({"sound": "yes"}, "notifier.sound"),
        ({"sound_file": ""}, "notifier.sound_file"),
        ({"command": "notify-send"}, "notifier.command"),
        ([], "'notifier' must be an object"),
    ],
)
def test_notifier_validation(notifier: object, msg: str) -> None:
    probs = problems_of(json.dumps({"version": 1, "interface": "eth0", "notifier": notifier}))
    assert any(msg in p for p in probs), probs


@pytest.mark.parametrize(
    "enforcement,msg",
    [
        ({"base_ttl": 5}, "enforcement.base_ttl"),
        ({"max_ttl": 100000}, "enforcement.max_ttl"),
        ({"base_ttl": 7200, "max_ttl": 3600}, "must not exceed"),
        ({"max_blocks": 70000}, "enforcement.max_blocks"),
        ({"protect_gateway_and_dns": "no"}, "protect_gateway_and_dns"),
        ({"block_unverified": True}, "enforcement.block_unverified"),
        ([], "'enforcement' must be an object"),
    ],
)
def test_enforcement_validation(enforcement: object, msg: str) -> None:
    probs = problems_of(json.dumps({"version": 1, "interface": "eth0",
                                    "enforcement": enforcement}))  # fmt: skip
    assert any(msg in p for p in probs), probs


def test_default_mode_is_alert_only() -> None:
    cfg = parse_config(json.dumps({"version": 1, "interface": "eth0"}))
    assert cfg.mode == "alert_only" and cfg.enforcement.protect_gateway_and_dns
