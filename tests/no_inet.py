"""Run a command unable to create IP sockets: the kernel tests' stand-in for
the unit's `RestrictAddressFamilies=AF_UNIX AF_NETLINK` (ADR-0023).

systemd implements that setting with a seccomp filter on socket(); this does
the same for AF_INET and AF_INET6 only, then execs the command. Usage:

    python tests/no_inet.py -- <command> [args...]

x86_64 only (the filter checks the syscall number for that architecture and
lets everything through on any other, so a wrong arch fails the test rather
than silently passing it).
"""

from __future__ import annotations

import ctypes
import errno
import os
import socket
import struct
import sys

AUDIT_ARCH_X86_64 = 0xC000003E
NR_SOCKET_X86_64 = 41
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
RET_ALLOW = 0x7FFF0000
RET_ERRNO = 0x00050000
LD_W_ABS, JEQ_K, RET_K = 0x20, 0x15, 0x06
# struct seccomp_data: int nr; u32 arch; u64 ip; u64 args[6]
OFF_NR, OFF_ARCH, OFF_ARG0 = 0, 4, 16


def _insn(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("=HBBI", code, jt, jf, k)


def install() -> None:
    prog = b"".join([
        _insn(LD_W_ABS, 0, 0, OFF_ARCH),                      # 0
        _insn(JEQ_K, 0, 6, AUDIT_ARCH_X86_64),                # 1 -> 8 if not x86_64
        _insn(LD_W_ABS, 0, 0, OFF_NR),                        # 2
        _insn(JEQ_K, 0, 4, NR_SOCKET_X86_64),                 # 3 -> 8 if not socket()
        _insn(LD_W_ABS, 0, 0, OFF_ARG0),                      # 4 family (low 32 bits)
        _insn(JEQ_K, 1, 0, socket.AF_INET),                   # 5 -> 7
        _insn(JEQ_K, 0, 1, socket.AF_INET6),                  # 6 -> 7 else 8
        _insn(RET_K, 0, 0, RET_ERRNO | errno.EAFNOSUPPORT),   # 7
        _insn(RET_K, 0, 0, RET_ALLOW),                        # 8
    ])  # fmt: skip
    buf = ctypes.create_string_buffer(prog)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = SockFprog(len(prog) // 8, ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_SECCOMP")


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] != "--":
        print(__doc__, file=sys.stderr)
        return 2
    install()
    os.execvp(argv[1], argv[1:])  # noqa: S606 - fixed argv from the test, no shell
    return 127  # not reached


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
