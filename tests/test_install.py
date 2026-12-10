"""Tests for scripts/install.sh and scripts/uninstall.sh.

The installer's real work (packages, build, systemd) was tested end to end in
fresh Ubuntu 24.04 systemd containers: as a normal user, as `sudo`, and as
root (docs/INSTALL.md, "How the installer was tested"). These tests pin the
decisions it makes from facts about the machine, using fake inputs:

  * which package manager and which packages for each distro (a fake
    /etc/os-release, through PWDOG_OS_RELEASE);
  * which card it watches and what goes on the allowlist (a stub `ip` on
    PATH, fake resolv.conf files through PWDOG_RESOLV_FILES);
  * that the machine check refuses what no package can fix (an old kernel,
    an unsupported CPU) before changing anything;
  * that bad arguments are refused before anything runs.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "scripts" / "install.sh"
UNINSTALL = ROOT / "scripts" / "uninstall.sh"

OS_RELEASES = {
    "ubuntu": 'NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n'
    'PRETTY_NAME="Ubuntu 24.04.1 LTS"\n',
    "debian": 'ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n',
    "mint": 'ID=linuxmint\nID_LIKE="ubuntu debian"\nPRETTY_NAME="Linux Mint 22"\n',
    "fedora": 'ID=fedora\nVERSION_ID=41\nPRETTY_NAME="Fedora Linux 41"\n',
    "rocky": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="Rocky Linux 10"\n',
    "arch": 'ID=arch\nPRETTY_NAME="Arch Linux"\n',
    "manjaro": 'ID=manjaro\nID_LIKE=arch\nPRETTY_NAME="Manjaro Linux"\n',
    "tumbleweed": 'ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n',
    "alpine": 'ID=alpine\nPRETTY_NAME="Alpine Linux v3.21"\n',
    # A hostile os-release must be read as text, never run.
    "hostile": 'ID=ubuntu\nPRETTY_NAME="$(touch "$PWDOG_MARKER")"\n',
}


def run(script: Path, *args: str, env: dict[str, str] | None = None,
        path_prefix: Path | None = None) -> subprocess.CompletedProcess[str]:  # fmt: skip
    full = dict(os.environ)
    full.update(env or {})
    if path_prefix is not None:
        full["PATH"] = f"{path_prefix}:{full['PATH']}"
    return subprocess.run(["bash", str(script), *args], capture_output=True, text=True,
                          env=full, timeout=60, check=False)  # fmt: skip


def os_release(tmp_path: Path, name: str) -> dict[str, str]:
    f = tmp_path / f"os-release-{name}"
    f.write_text(OS_RELEASES[name])
    return {"PWDOG_OS_RELEASE": str(f)}


@pytest.mark.parametrize(
    ("distro", "pm"),
    [("ubuntu", "apt"), ("debian", "apt"), ("mint", "apt"), ("fedora", "dnf"),
     ("rocky", "dnf"), ("arch", "pacman"), ("manjaro", "pacman"),
     ("tumbleweed", "zypper"), ("alpine", "unknown")],
)  # fmt: skip
def test_package_manager_from_id_then_id_like(tmp_path: Path, distro: str, pm: str) -> None:
    res = run(INSTALL, "--print-pm", env=os_release(tmp_path, distro))
    assert res.returncode == 0
    assert res.stdout.strip() == pm


def test_packages_name_each_distros_bpftool(tmp_path: Path) -> None:
    def pkgs(distro: str) -> set[str]:
        res = run(INSTALL, "--print-packages", env=os_release(tmp_path, distro))
        assert res.returncode == 0, res.stderr
        return set(res.stdout.split())

    ubuntu, debian, fedora, arch = pkgs("ubuntu"), pkgs("debian"), pkgs("fedora"), pkgs("arch")
    # Ubuntu ships bpftool inside linux-tools; Debian and Fedora as `bpftool`; Arch as `bpf`.
    assert "linux-tools-common" in ubuntu and "bpftool" not in ubuntu
    assert "bpftool" in debian and "linux-tools-common" not in debian
    assert {"libbpf-devel", "bpftool", "clang"} <= fedora
    assert {"bpf", "libbpf", "clang", "python"} <= arch
    for found in (ubuntu, debian):
        assert {"clang", "libbpf-dev", "python3-venv", "libcap2-bin", "pkg-config"} <= found
    # Linux Mint (ID_LIKE ubuntu) gets the Ubuntu list.
    assert pkgs("mint") == ubuntu


def test_unknown_distro_has_no_package_list(tmp_path: Path) -> None:
    res = run(INSTALL, "--print-packages", env=os_release(tmp_path, "alpine"))
    assert res.returncode == 1


def test_os_release_is_read_not_executed(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    res = run(INSTALL, "--print-pm",
              env={"PWDOG_MARKER": str(marker), **os_release(tmp_path, "hostile")})  # fmt: skip
    assert res.stdout.strip() == "apt"
    assert not marker.exists()


@pytest.fixture
def fake_ip(tmp_path: Path) -> Path:
    """A stub `ip` that answers like a home machine on Wi-Fi with IPv6."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub = bindir / "ip"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        'case "$*" in\n'
        '  "-o route get 1.1.1.1") echo "1.1.1.1 via 192.168.1.1 dev wlp2s0 src 192.168.1.50 uid 1000 \\    cache" ;;\n'  # noqa: E501
        '  "-4 route show default dev wlp2s0") echo "default via 192.168.1.1 proto dhcp src 192.168.1.50 metric 600" ;;\n'  # noqa: E501
        '  "-6 route show default dev wlp2s0") echo "default via fe80::1 proto ra metric 600 pref medium" ;;\n'  # noqa: E501
        '  *) exit 1 ;;\n'
        "esac\n"
    )
    stub.chmod(0o755)
    return bindir


def test_interface_is_the_default_route_card(fake_ip: Path) -> None:
    res = run(INSTALL, "--print-interface", path_prefix=fake_ip)
    assert res.stdout.strip() == "wlp2s0"


def test_allowlist_gets_gateways_and_dns_but_not_loopback(tmp_path: Path, fake_ip: Path) -> None:
    resolved = tmp_path / "resolved.conf"
    resolved.write_text("nameserver 192.168.1.1\nnameserver 2001:db8::53%wlp2s0\n")
    stub = tmp_path / "resolv.conf"
    stub.write_text("# systemd-resolved stub\nnameserver 127.0.0.53\noptions edns0\n"
                    "nameserver not-an-address;rm\n")  # fmt: skip
    res = run(INSTALL, "--print-allow", path_prefix=fake_ip,
              env={"PWDOG_RESOLV_FILES": f"{resolved} {stub}"})  # fmt: skip
    assert res.returncode == 0, res.stderr
    # gateway once (it is also the DNS server), IPv6 gateway, upstream DNS without its zone;
    # the 127.0.0.53 stub resolver and the junk line are dropped.
    assert res.stdout.split() == ["192.168.1.1/32", "fe80::1/128", "2001:db8::53/128"]


@pytest.mark.parametrize(
    ("args", "message"),
    [(["--interface", "../../etc"], "not a valid interface name"),
     (["--interface", "-x"], "not a valid interface name"),
     (["--mode", "chaos"], "--mode must be"),
     (["--config", "/nonexistent/config.json"], "no such file"),
     (["--frobnicate"], "unknown option")],
)  # fmt: skip
def test_bad_arguments_refused_before_anything_runs(args: list[str], message: str) -> None:
    res = run(INSTALL, *args)
    assert res.returncode == 1
    assert message in res.stderr
    assert "Checking this machine" not in res.stdout


def test_help_lists_the_options() -> None:
    res = run(INSTALL, "--help")
    assert res.returncode == 0
    for opt in ("--interface", "--mode", "--check", "--build-only", "--reconfigure", "--no-geoip"):
        assert opt in res.stdout


def test_check_refuses_a_kernel_without_cap_bpf(tmp_path: Path) -> None:
    env = {"PWDOG_KERNEL_RELEASE": "5.4.0-200-generic", **os_release(tmp_path, "ubuntu")}
    res = run(INSTALL, "--check", env=env)
    assert res.returncode == 1
    assert "older than 5.8" in res.stdout
    assert "nothing was changed" in res.stderr


def test_check_refuses_a_config_whose_card_does_not_exist(tmp_path: Path) -> None:
    cfg = tmp_path / "config.json"
    cfg.write_text((ROOT / "config" / "config.json").read_text().replace("ens160", "nosuch0"))
    res = run(INSTALL, "--check", "--config", str(cfg), env=os_release(tmp_path, "ubuntu"))
    assert res.returncode == 1
    assert "interface nosuch0 does not exist" in res.stdout


def test_check_refuses_an_unsupported_cpu(tmp_path: Path) -> None:
    res = run(INSTALL, "--check", env={"PWDOG_MACHINE": "i686", **os_release(tmp_path, "ubuntu")})
    assert res.returncode == 1
    assert "only x86_64 and aarch64" in res.stdout


def test_check_on_a_pre_tcx_kernel_warns_udp_off(tmp_path: Path) -> None:
    env = {"PWDOG_KERNEL_RELEASE": "6.1.0-28-amd64", **os_release(tmp_path, "debian")}
    res = run(INSTALL, "--check", env=env)
    assert "UDP scan detection stays off" in res.stdout
    assert "older than 5.8" not in res.stdout


def test_uninstall_dry_run_changes_nothing() -> None:
    res = run(UNINSTALL, "--dry-run")
    assert res.returncode == 0, res.stderr
    assert "removed:" not in res.stdout
    assert all(line.startswith(("would run:", "kept:")) for line in res.stdout.splitlines())


def test_scripts_pass_bash_syntax_check() -> None:
    for script in (INSTALL, UNINSTALL):
        subprocess.run(["bash", "-n", str(script)], check=True, timeout=30)
