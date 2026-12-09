"""Phase 10: the sensor's own capability drop (ADR-0021)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from pwdog import privdrop

ROOT = Path(__file__).resolve().parents[1]
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="holding capabilities needs root")


def test_reads_capability_sets_from_proc_status(tmp_path: Path) -> None:
    status = tmp_path / "status"
    status.write_text(
        "Name:\tpython\nCapInh:\t0000000000000000\nCapPrm:\t000000c000001000\n"
        "CapEff:\t000000c000001000\nCapBnd:\t000000c000001000\nCapAmb:\t000000c000001000\n"
    )
    sets = privdrop.capabilities(status)
    # bit 12 CAP_NET_ADMIN, 38 CAP_PERFMON, 39 CAP_BPF; the bounding set is not reported
    assert sets["CapAmb"] == (1 << 12) | (1 << 38) | (1 << 39)
    assert set(sets) == {"CapInh", "CapPrm", "CapEff", "CapAmb"}
    assert privdrop.holds_any(sets)
    assert not privdrop.holds_any(dict.fromkeys(sets, 0))


def test_a_status_file_without_capability_lines_is_an_error(tmp_path: Path) -> None:
    status = tmp_path / "status"
    status.write_text("Name:\tpython\n")
    with pytest.raises(privdrop.PrivDropError):
        privdrop.capabilities(status)


def _child(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # each case in a fresh process: a drop can't be undone
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=30, cwd=ROOT
    )


@needs_root
def test_drop_all_leaves_nothing_and_sets_no_new_privs() -> None:
    res = _child(
        "from pwdog import privdrop\n"
        "before = privdrop.drop_all()\n"
        "assert privdrop.holds_any(before)\n"
        "assert not privdrop.holds_any()\n"
        "line = [l for l in open('/proc/self/status') if l.startswith('NoNewPrivs')][0]\n"
        "assert line.split()[1] == '1', line\n"
        "import os\n"
        "try:\n"
        "    os.setuid(0)\n"  # still uid 0 but without CAP_SETUID: a no-op, allowed
        "    os.chown('/', 1, 1)\n"  # needs CAP_CHOWN, gone
        "except PermissionError:\n"
        "    print('powerless')\n"
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "powerless"


@needs_root
def test_refuses_to_half_drop_in_a_threaded_process() -> None:
    res = _child(
        "import threading, time\n"
        "from pwdog import privdrop\n"
        "threading.Thread(target=time.sleep, args=(2,), daemon=True).start()\n"
        "try:\n"
        "    privdrop.drop_all()\n"
        "except privdrop.PrivDropError as e:\n"
        "    print('refused', 'per thread' in str(e))\n"
        "print('still holds', privdrop.holds_any())\n"
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.split("\n")[:2] == ["refused True", "still holds True"]
