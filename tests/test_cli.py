"""Phase 10: the `pwdog` command, the service config and the unit file."""

from __future__ import annotations

import configparser
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pwdog import cli

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import service_config  # noqa: E402


def test_config_resolution_order(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    etc = tmp_path / "etc.json"
    monkeypatch.setattr(cli, "DEFAULT_PATH", etc)
    assert cli.find_config("x.json", {"PWDOG_CONFIG": "y.json"}) == Path("x.json")
    assert cli.find_config(None, {"PWDOG_CONFIG": "y.json"}) == Path("y.json")
    assert cli.find_config(None, {}) == cli.DEV_PATH  # no service installed
    etc.write_text("{}")
    assert cli.find_config(None, {}) == etc  # the installed service wins


def test_log_dir_comes_from_the_config_even_if_it_is_otherwise_broken(tmp_path: Path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"version": 99, "logging": {"dir": "/var/log/pwdog"}}))
    assert cli.log_dir(cfg) == Path("/var/log/pwdog")
    cfg.write_text("not json")
    assert cli.log_dir(cfg) == Path("logs")
    assert cli.log_dir(tmp_path / "missing.json") == Path("logs")


def test_commands_are_dispatched_with_the_resolved_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from pwdog import ctl, logs

    calls: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(ctl, "main", lambda a: calls.append(("ctl", a)) or 0)
    monkeypatch.setattr(logs, "main", lambda a: calls.append(("logs", a)) or 0)
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"logging": {"dir": "/srv/logs"}}))
    assert cli.main(["--config", str(cfg), "block", "10.0.0.5", "--ttl", "60"]) == 0
    assert cli.main([f"--config={cfg}", "logs", "query", "--type", "syn_scan"]) == 0
    assert calls == [
        ("ctl", ["--config", str(cfg), "block", "10.0.0.5", "--ttl", "60"]),
        ("logs", ["--dir", "/srv/logs", "query", "--type", "syn_scan"]),
    ]


def test_unknown_command_and_help() -> None:
    assert cli.main(["frobnicate"]) == 2
    assert cli.main([]) == 2
    assert cli.main(["--help"]) == 0


def test_installed_entry_point_runs() -> None:
    res = subprocess.run([sys.executable, "-m", "pwdog.cli", "version"], capture_output=True,
                         text=True, timeout=30, check=True)  # fmt: skip
    assert res.stdout.startswith("pwdog ")


def test_service_config_moves_only_the_paths_and_adds_the_installer() -> None:
    raw = json.loads((ROOT / "config" / "config.json").read_text())
    out = service_config.service_config(raw, [1000])
    assert out["logging"]["dir"] == "/var/log/pwdog"
    assert out["control"]["socket"] == "/run/pwdog/pwdog.sock"
    assert out["control"]["admin_uids"] == [1000]
    assert out["profiler"]["geoip_city_db"].startswith("/usr/local/share/pwdog/geoip/")
    for key in ("detection", "allowlist", "mode", "interface", "enforcement"):
        assert out[key] == raw[key]  # lab tuning kept
    assert raw["logging"]["dir"] == "logs"  # input not modified


def test_service_config_script_validates_and_refuses_root_as_admin(tmp_path: Path) -> None:
    script = ROOT / "scripts" / "service_config.py"
    src = str(ROOT / "config" / "config.json")
    ok = subprocess.run([sys.executable, str(script), src, "--admin-uid", "1000"],
                        capture_output=True, text=True, timeout=30)  # fmt: skip
    assert ok.returncode == 0 and json.loads(ok.stdout)["control"]["admin_uids"] == [1000]
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"version": 1, "interface": "eth0", "mode": "chaos"}))
    res = subprocess.run([sys.executable, str(script), str(bad)], capture_output=True,
                         text=True, timeout=30)  # fmt: skip
    assert res.returncode == 1 and "rejected" in res.stderr
    res = subprocess.run([sys.executable, str(script), str(bad), "--admin-uid", "0"],
                         capture_output=True, text=True, timeout=30)  # fmt: skip
    assert res.returncode == 2


def _unit() -> configparser.ConfigParser:
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str  # type: ignore[assignment,method-assign]
    unit.read(ROOT / "systemd" / "pwdog.service")
    return unit


def test_unit_grants_exactly_three_capabilities_and_no_privilege_gain() -> None:
    svc = _unit()["Service"]
    three = {"CAP_BPF", "CAP_NET_ADMIN", "CAP_PERFMON"}  # ADR-0010
    assert set(svc["CapabilityBoundingSet"].split()) == three
    assert set(svc["AmbientCapabilities"].split()) == three
    assert svc["User"] == "pwdog" and svc["NoNewPrivileges"] == "yes"
    assert svc["ProtectSystem"] == "strict" and svc["ProtectHome"] == "yes"
    assert "--alerts-only" in svc["ExecStart"]
    assert "/etc/portwatchdog/config.json" in svc["ExecStart"]


def test_unit_forbids_all_network_use() -> None:
    """ADR-0023: no IP or packet sockets (seccomp on socket()), and a cgroup
    filter that drops every IP packet the service sends or receives. Not
    PrivateNetwork: in an empty namespace there is no NIC to attach XDP to."""
    svc = _unit()["Service"]
    assert set(svc["RestrictAddressFamilies"].split()) == {"AF_UNIX", "AF_NETLINK"}
    assert svc["IPAddressDeny"] == "any"
    assert "IPAddressAllow" not in svc
    assert svc.get("PrivateNetwork", "no") == "no"


def test_unit_directories_match_the_service_config() -> None:
    svc = _unit()["Service"]
    assert svc["LogsDirectory"] == "pwdog" and service_config.LOG_DIR == "/var/log/pwdog"
    assert svc["RuntimeDirectory"] == "pwdog"
    assert Path(service_config.SOCKET).parent == Path("/run/pwdog")
    for key in ("LogsDirectoryMode", "RuntimeDirectoryMode", "StateDirectoryMode"):
        assert svc[key] == "0750"  # what the logger and control socket insist on


class _Unreadable:
    """/etc/portwatchdog as seen by a user not (yet) in the pwdog group."""

    def exists(self) -> bool:
        raise PermissionError(13, "Permission denied", "/etc/portwatchdog/config.json")

    def __str__(self) -> str:
        return "/etc/portwatchdog/config.json"


def test_user_outside_the_pwdog_group_gets_advice_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Lab finding (Phase 10): right after `make install-service` the operator's
    new group membership isn't active until they log in again, and every
    `pwdog` command died with a PermissionError traceback from stat()."""
    monkeypatch.delenv("PWDOG_CONFIG", raising=False)
    monkeypatch.setattr(cli, "DEFAULT_PATH", _Unreadable())
    for argv in (["status"], ["logs", "stats"], ["profiles", "list"]):
        assert cli.main(argv) == 1
        err = capsys.readouterr().err
        assert "Traceback" not in err
        assert "permission denied: /etc/portwatchdog/config.json" in err
        assert "log out and back in" in err
        assert f"sg pwdog -c 'pwdog {' '.join(argv)}'" in err


def _recipe(target: str) -> list[str]:
    lines = Path("Makefile").read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"{target}:"))
    out = []
    for line in lines[start + 1:]:
        if not line.startswith("\t"):
            break
        out.append(line.strip())
    return out


@pytest.mark.parametrize(("target", "unit"), [
    ("install-service", "pwdog.service"),
    ("install-notifier", "pwdog-notifier.service"),
])  # fmt: skip
def test_reinstall_restarts_the_running_unit(target: str, unit: str) -> None:
    """Lab finding (Phase 11): after PR 11 Abi re-ran `make install-service`;
    /opt/pwdog had the new code but the service kept running the old one
    (active since before the install). `enable --now` starts a stopped unit
    and does nothing to a running one."""
    recipe = _recipe(target)
    if any(line.startswith("scripts/install.sh") for line in recipe):
        # The service install moved into scripts/install.sh (one path for
        # the lab and for everyone else): check the script's commands.
        recipe = [ln.strip() for ln in Path("scripts/install.sh").read_text().splitlines()]
        recipe = [ln.removeprefix("as_root ") for ln in recipe if not ln.startswith("#")]
    assert not any("enable --now" in line for line in recipe), recipe
    assert any(line.endswith(f"restart {unit}") for line in recipe), recipe


def test_service_config_for_a_new_machine_replaces_the_lab_settings() -> None:
    raw = json.loads((ROOT / "config" / "config.json").read_text())
    out = service_config.service_config(
        raw, [1000], interface="wlp2s0", clear_allowlist=True,
        allow=["192.168.1.1/32", "fe80::1/128", "192.168.1.1/32"], mode="alert_only",
    )  # fmt: skip
    assert out["interface"] == "wlp2s0"
    assert out["allowlist"] == ["192.168.1.1/32", "fe80::1/128"]  # lab 10.10.10.1 gone, no dupes
    assert out["mode"] == "alert_only"
    assert out["detection"] == raw["detection"]
    # Without --clear-allowlist, --allow adds to what the config already has.
    kept = service_config.service_config(raw, [], allow=["192.0.2.1/32"])
    assert kept["allowlist"] == raw["allowlist"] + ["192.0.2.1/32"]


def test_service_config_script_refuses_a_bad_allow_entry() -> None:
    script = ROOT / "scripts" / "service_config.py"
    src = str(ROOT / "config" / "config.json")
    res = subprocess.run([sys.executable, str(script), src, "--interface", "eth0",
                          "--clear-allowlist", "--allow", "10.0.0.5/8"],
                         capture_output=True, text=True, timeout=30)  # fmt: skip
    assert res.returncode == 1 and "allowlist" in res.stderr
