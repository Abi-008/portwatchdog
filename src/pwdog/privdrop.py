"""Drop every Linux capability this process holds (Phase 10, ADR-0021).

Why the sensor ever holds capabilities: as a systemd service it runs as the
unprivileged `pwdog` user with NoNewPrivileges=yes. Under no_new_privs the
kernel refuses to *add* file capabilities on execve, so the loader's
`setcap` capabilities alone would not work there. The unit therefore gives
the sensor the three capabilities as *ambient* capabilities, only so that
it can pass them to the loader it starts (the loader keeps a capability it
already had in its parent: nothing is gained, so no_new_privs allows it).
Once the loader has attached XDP and dropped its own, the sensor has no use
for them and drops them here, before any other thread exists.

Capabilities are per thread on Linux. capset(2) changes only the calling
thread, unlike setuid(2) which glibc broadcasts to all threads. A thread
started before the drop would keep its capabilities, so `drop_all()`
refuses to run in a multi-threaded process instead of half-dropping.

No external dependency: two syscalls through ctypes, then a re-read of
/proc/self/status to prove the result instead of trusting return codes.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import threading
from pathlib import Path

PR_SET_NO_NEW_PRIVS = 38
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
LINUX_CAPABILITY_VERSION_3 = 0x20080522
SYS_CAPSET = {"x86_64": 126, "aarch64": 91}

CAP_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapAmb")


class PrivDropError(RuntimeError):
    """Capabilities could not be dropped; the caller must not continue."""


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def capabilities(status: Path = Path("/proc/self/status")) -> dict[str, int]:
    """This thread's capability sets as bitmasks, read from the kernel's own report."""
    sets = {}
    for line in status.read_text().splitlines():
        name, _, value = line.partition(":")
        if name in CAP_FIELDS:
            sets[name] = int(value.strip(), 16)
    missing = set(CAP_FIELDS) - set(sets)
    if missing:
        raise PrivDropError(f"{status} lacks {sorted(missing)}")
    return sets


def holds_any(sets: dict[str, int] | None = None) -> bool:
    sets = capabilities() if sets is None else sets
    return any(sets.values())


def drop_all() -> dict[str, int]:
    """Clear ambient, permitted, effective and inheritable sets; set no_new_privs.

    Returns the sets before the drop (for the log). Raises PrivDropError if
    anything is left afterwards: a sensor that meant to drop and didn't
    must stop, not run privileged.
    """
    before = capabilities()
    if threading.active_count() != 1:
        raise PrivDropError(
            f"{threading.active_count()} threads running: capabilities are per thread, "
            "drop them before starting any"
        )
    machine = os.uname().machine
    if machine not in SYS_CAPSET:
        raise PrivDropError(f"no capset syscall number known for {machine}")
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    if libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
        raise PrivDropError(f"clearing ambient capabilities: {os.strerror(ctypes.get_errno())}")
    hdr = _CapHeader(LINUX_CAPABILITY_VERSION_3, 0)
    data = (_CapData * 2)()  # version 3: two 32-bit words per set, all zero
    if libc.syscall(SYS_CAPSET[machine], ctypes.byref(hdr), data) != 0:
        raise PrivDropError(f"capset: {os.strerror(ctypes.get_errno())}")
    # Also no later privilege gain through a setuid or file-capability binary.
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise PrivDropError(f"no_new_privs: {os.strerror(ctypes.get_errno())}")
    after = capabilities()
    left = {k: v for k, v in after.items() if k != "CapBnd" and v}
    if left:
        raise PrivDropError(f"capabilities left after drop: {left}")
    return before
