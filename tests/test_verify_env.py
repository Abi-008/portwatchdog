"""Tests for scripts/verify_env.sh.

The script reads real system state (/sys, /proc, PATH). To test it without a
real lab VM, each test builds a fake machine in a temp directory: a fake BTF
file, a fake /sys/class/net/<card>/device/driver symlink, fake libbpf headers,
and a PATH containing only stub tools plus the basic utilities the script
needs. The PWDOG_* variables point the script at that fake machine.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_env.sh"

# Real utilities the script calls; symlinked into the hermetic PATH.
BASE_UTILS = ["bash", "env", "uname", "stat", "cat", "head", "grep", "awk",
              "basename", "readlink"]

STUB_VERSIONS = {
    "clang": "Ubuntu clang version 18.1.3 (1ubuntu1)",
    "llvm-strip": "LLVM (http://llvm.org/):\n  LLVM version 18.1.3",
    "bpftool": "bpftool v7.4.0\nusing libbpf v1.4",
    "setcap": "setcap",
    "getcap": "getcap",
}


@dataclass
class FakeMachine:
    root: Path
    kernel: str = "6.8.0-49-generic"
    driver: str = "vmxnet3"
    tools: dict[str, str] = field(default_factory=lambda: dict(STUB_VERSIONS))
    broken_tools: set[str] = field(default_factory=set)
    btf: bool = True
    libbpf: bool = True

    ip_output: str | None = None  # what a stub `ip -o -4 addr show dev X` prints

    def run(self, iface: str = "ens37") -> subprocess.CompletedProcess[str]:
        bindir = self.root / "bin"
        bindir.mkdir(exist_ok=True)
        for util in BASE_UTILS:
            real = shutil.which(util)
            assert real, f"test host lacks {util}"
            (bindir / util).symlink_to(real)
        (bindir / "python3").symlink_to(sys.executable)
        for name, version in self.tools.items():
            stub = bindir / name
            if name in self.broken_tools:
                # What Ubuntu's bpftool wrapper does when linux-tools-$(uname -r) is missing.
                stub.write_text(
                    "#!/bin/sh\necho 'WARNING: bpftool not found for kernel' >&2\nexit 2\n"
                )
            else:
                stub.write_text(f"#!/bin/sh\ncat <<'X'\n{version}\nX\n")
            stub.chmod(0o755)

        if self.ip_output is not None:
            stub = bindir / "ip"
            stub.write_text(f"#!/bin/sh\ncat <<'X'\n{self.ip_output}\nX\n")
            stub.chmod(0o755)

        btf = self.root / "vmlinux"
        if self.btf:
            # BTF magic + padding; the script only checks that the file is non-empty.
            btf.write_bytes(b"\x9f\xeb" + b"\0" * 64)

        net = self.root / "net"
        drv = self.root / "drivers" / self.driver
        drv.mkdir(parents=True)
        (net / "ens37" / "device").mkdir(parents=True)
        (net / "ens37" / "device" / "driver").symlink_to(drv)

        inc = self.root / "include"
        if self.libbpf:
            (inc / "bpf").mkdir(parents=True)
            (inc / "bpf" / "bpf_helpers.h").write_text("/* stub */\n")

        jit = self.root / "jit"
        jit.write_text("1\n")

        env = {
            "PATH": str(bindir),
            "PWDOG_KERNEL_RELEASE": self.kernel,
            "PWDOG_BTF_PATH": str(btf),
            "PWDOG_SYSFS_NET": str(net),
            "PWDOG_INCLUDE_DIR": str(inc),
            "PWDOG_BPF_JIT_PATH": str(jit),
            "VIRTUAL_ENV": "/fake/.venv",
        }
        return subprocess.run(
            [str(bindir / "bash"), str(SCRIPT), iface],
            env=env, capture_output=True, text=True, timeout=30, check=False,
        )


def line(out: str, check: str) -> str:
    """Return the status line for one check, e.g. '[PASS] btf  ...'."""
    for ln in out.splitlines():
        if ln[7:].split(" ", 1)[0] == check:
            return ln
    raise AssertionError(f"no line for {check!r} in:\n{out}")


@pytest.fixture
def machine(tmp_path: Path) -> FakeMachine:
    return FakeMachine(root=tmp_path)


def test_target_lab_passes(machine: FakeMachine) -> None:
    """Ubuntu 24.04 + vmxnet3 + full toolchain: everything PASSes, exit 0."""
    r = machine.run()
    assert r.returncode == 0, r.stdout
    assert "[FAIL]" not in r.stdout and "[WARN]" not in r.stdout
    assert "native XDP" in line(r.stdout, "nic")
    assert "summary: 0 failed, 0 warnings" in r.stdout


def test_missing_btf_fails(machine: FakeMachine) -> None:
    machine.btf = False
    r = machine.run()
    assert r.returncode == 1
    assert line(r.stdout, "btf").startswith("[FAIL]")


def test_e1000_is_generic_xdp_warning(machine: FakeMachine) -> None:
    """VMware's default card: works, but the .vmx edit didn't stick."""
    machine.driver = "e1000"
    r = machine.run()
    assert r.returncode == 0
    assert line(r.stdout, "nic").startswith("[WARN]")
    assert "vmxnet3" in r.stdout  # the fix line names the .vmx change


def test_vmxnet3_on_old_kernel_warns(machine: FakeMachine) -> None:
    machine.kernel = "6.5.0-41-generic"
    r = machine.run()
    assert r.returncode == 0
    assert line(r.stdout, "kernel").startswith("[WARN]")
    assert "generic XDP only" in line(r.stdout, "nic")


def test_kernel_without_cap_bpf_fails(machine: FakeMachine) -> None:
    machine.kernel = "5.4.0-200-generic"
    r = machine.run()
    assert r.returncode == 1
    assert line(r.stdout, "kernel").startswith("[FAIL]")


def test_bpftool_wrapper_without_kernel_package_fails(machine: FakeMachine) -> None:
    """On PATH is not enough: Ubuntu's wrapper exits non-zero without linux-tools-$(uname -r)."""
    machine.broken_tools = {"bpftool"}
    r = machine.run()
    assert r.returncode == 1
    assert "linux-tools-" in r.stdout


def test_missing_clang_fails_with_install_hint(machine: FakeMachine) -> None:
    del machine.tools["clang"]
    r = machine.run()
    assert r.returncode == 1
    assert "sudo apt install -y clang" in r.stdout


def test_old_clang_fails(machine: FakeMachine) -> None:
    machine.tools["clang"] = "clang version 10.0.0"
    r = machine.run()
    assert line(r.stdout, "clang").startswith("[FAIL]")


def test_missing_libbpf_headers_fail(machine: FakeMachine) -> None:
    machine.libbpf = False
    r = machine.run()
    assert r.returncode == 1
    assert "libbpf-dev" in r.stdout


@pytest.mark.parametrize("bad", ["../../etc", "ens37;id", "a" * 16, "-rf"])
def test_hostile_interface_names_are_refused(machine: FakeMachine, bad: str) -> None:
    """The interface name becomes a path under /sys: no traversal, no metacharacters."""
    r = machine.run(iface=bad)
    assert r.returncode == 1
    nic = line(r.stdout, "nic")
    assert nic.startswith("[FAIL]") and "not a valid interface name" in nic


def test_unknown_interface_fails(machine: FakeMachine) -> None:
    r = machine.run(iface="ens99")
    assert r.returncode == 1
    assert "does not exist" in line(r.stdout, "nic")


def test_nat_card_instead_of_lab_card_warns(machine: FakeMachine) -> None:
    """Passing the NAT card (192.168.x.x) by mistake must not pass silently."""
    machine.ip_output = "2: ens37    inet 192.168.174.133/24 brd 192.168.174.255 scope global"
    r = machine.run()
    assert line(r.stdout, "lab").startswith("[WARN]")
    assert "192.168.174.133/24" in r.stdout


def test_lab_card_does_not_warn(machine: FakeMachine) -> None:
    machine.ip_output = "3: ens37    inet 10.10.10.10/24 brd 10.10.10.255 scope global"
    r = machine.run()
    assert "[WARN]" not in r.stdout


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck not installed")
def test_script_passes_shellcheck() -> None:
    r = subprocess.run(["shellcheck", str(SCRIPT)], capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stdout


def test_script_is_executable() -> None:
    assert os.access(SCRIPT, os.X_OK)
