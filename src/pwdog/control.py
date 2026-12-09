"""Control channel: the sensor answers CLI requests over a Unix socket (Phase 8).

v1's `portwatchdog_interface` let the CLI drive the engine, and its block path
ended in `subprocess.run(["portwall", "block-ip", ip])` writing a rule string
to /dev/portwall as root. v2's channel (ADR-0019):

* **Transport.** A Unix stream socket (`control.socket`, 0660, in a 0750
  directory we own). Never TCP: nothing off the host can reach it, and the
  kernel tells us exactly who is on the other end.
* **Who.** Each connection's peer credentials (SO_PEERCRED: pid, uid, gid,
  filled in by the kernel at connect(), unforgeable by the client) decide
  its role: root, our own uid and `admin_uids` are admin; `read_uids` may
  only read; anyone else is refused and logged. File permissions are the
  first gate, peer credentials the second.
* **What.** One JSON object per line, at most 4096 bytes:
  `{"v": 1, "cmd": "status"}`. Commands and their arguments are checked
  against a fixed table before anything runs; there is no shell, no string
  that becomes a command line, and no generic "eval". One JSON line back:
  `{"ok": true, "data": {...}}` or `{"ok": false, "error": "..."}`.
* **Threading.** A small server thread accepts and parses; the sensor's own
  loop executes the request between packets (`serve_pending`) and hands
  the answer back. So detector state is only ever touched by one thread,
  and a slow or hostile client can stall only its own connection (bounded
  clients, timeouts, requests per connection).

Commands: ping, status, profile <ip>, top [n], blocks (read); reload,
block <ip> [ttl], unblock <ip>, unblock_all, resume (admin, Phase 9).
"""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import queue
import selectors
import socket
import stat
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = 1
MAX_LINE = 4096
MAX_REPLY = 1 << 20
MAX_REQUESTS_PER_CONN = 64
IDLE_TIMEOUT = 10.0
ANSWER_TIMEOUT = 5.0  # how long a client waits for the sensor loop
MAX_SUN_PATH = 107

# command -> (role needed, {arg: validator})
READ, ADMIN = "read", "admin"


def _ip(value: Any) -> str:
    return str(ipaddress.ip_address(value))


def _top_n(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 100:
        raise ValueError("n must be an integer 1-100")
    return value


def _ttl(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 86400:
        raise ValueError("ttl must be an integer 1-86400 seconds")
    return value


COMMANDS: dict[str, tuple[str, dict[str, Callable[[Any], Any]]]] = {
    "ping": (READ, {}),
    "status": (READ, {}),
    "profile": (READ, {"ip": _ip}),
    "top": (READ, {"n": _top_n}),
    "blocks": (READ, {}),
    "reload": (ADMIN, {}),
    "block": (ADMIN, {"ip": _ip, "ttl": _ttl}),  # Phase 9
    "unblock": (ADMIN, {"ip": _ip}),
    "unblock_all": (ADMIN, {}),
    "resume": (ADMIN, {}),  # re-arm automatic blocking after the circuit breaker
}
OPTIONAL_ARGS = {"top": {"n"}, "block": {"ttl"}}


class ControlError(Exception):
    """The control socket can't be set up safely."""


@dataclass(frozen=True)
class Peer:
    pid: int
    uid: int
    gid: int
    role: str


@dataclass
class Request:
    peer: Peer
    cmd: str
    args: dict[str, Any]
    done: threading.Event = field(default_factory=threading.Event)
    reply: dict[str, Any] | None = None


def peer_credentials(conn: socket.socket) -> tuple[int, int, int]:
    """(pid, uid, gid) of the process at the other end, as the kernel recorded it."""
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def parse_request(line: bytes, role: str) -> tuple[str, dict[str, Any]]:
    """Validate one request line for a peer with `role`. Raises ValueError with a reason."""
    if len(line) > MAX_LINE:
        raise ValueError("request too long")
    try:
        obj = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        raise ValueError("not JSON") from None
    if not isinstance(obj, dict):
        raise ValueError("request must be a JSON object")
    if obj.get("v") != PROTOCOL_VERSION:
        raise ValueError(f"unsupported protocol version (this sensor speaks v{PROTOCOL_VERSION})")
    unknown = set(obj) - {"v", "cmd", "args"}
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    cmd = obj.get("cmd")
    if not isinstance(cmd, str) or cmd not in COMMANDS:
        raise ValueError(f"unknown command; known: {', '.join(sorted(COMMANDS))}")
    needed, spec = COMMANDS[cmd]
    if needed == ADMIN and role != ADMIN:
        raise PermissionError(f"'{cmd}' needs admin rights")
    raw_args = obj.get("args", {})
    if not isinstance(raw_args, dict):
        raise ValueError("args must be an object")
    extra = set(raw_args) - set(spec)
    if extra:
        raise ValueError(f"unknown argument(s) for {cmd}: {', '.join(sorted(extra))}")
    args: dict[str, Any] = {}
    for name, check in spec.items():
        if name not in raw_args:
            if name in OPTIONAL_ARGS.get(cmd, set()):
                continue
            raise ValueError(f"{cmd} needs argument '{name}'")
        try:
            args[name] = check(raw_args[name])
        except (ValueError, TypeError) as exc:
            raise ValueError(f"bad {name}: {exc}") from None
    return cmd, args


def prepare_socket_path(path: Path) -> None:
    """Make the socket's directory (0750, ours) and clear a stale socket.

    Refuses to start if another sensor is answering on the socket, or if
    something that isn't a socket sits at the path (never delete a file we
    didn't make).
    """
    if len(os.fsencode(path)) > MAX_SUN_PATH:
        raise ControlError(f"socket path too long for a Unix socket: {path}")
    parent = path.parent
    parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    st = os.lstat(parent)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ControlError(f"{parent} is not a real directory")
    if st.st_uid != os.geteuid():
        raise ControlError(f"{parent} is owned by uid {st.st_uid}, not us")
    if st.st_mode & 0o022:
        raise ControlError(f"{parent} is writable by others: anyone could replace the socket")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise ControlError(f"{path} exists and is not a socket; not touching it")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(1.0)
        probe.connect(str(path))
    except OSError as exc:
        if exc.errno not in (errno.ECONNREFUSED, errno.ENOENT):
            raise ControlError(f"{path}: {exc.strerror}") from None
        os.unlink(path)  # stale: left by a sensor that died
        return
    finally:
        probe.close()
    raise ControlError(f"another sensor is already answering on {path}")


@dataclass
class _Conn:
    sock: socket.socket
    peer: Peer
    buf: bytes = b""
    requests: int = 0
    last: float = 0.0


class ControlServer:
    """Unix-socket server; requests are executed on the sensor's thread via serve_pending()."""

    def __init__(
        self,
        path: Path,
        admin_uids: tuple[int, ...] = (),
        read_uids: tuple[int, ...] = (),
        max_clients: int = 16,
        audit: Callable[[dict[str, Any]], None] | None = None,
        start: bool = True,
    ) -> None:
        self.path = path
        self.admins = {0, os.geteuid(), *admin_uids}
        self.readers = set(read_uids)
        self.max_clients = max_clients
        self.audit = audit or (lambda rec: None)
        self.pending: queue.Queue[Request] = queue.Queue(maxsize=64)
        self.refused = 0
        self._stop = threading.Event()
        self._audit_q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=256)
        prepare_socket_path(path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o117)  # the socket is born 0660: no window where others can connect
        try:
            self.sock.bind(str(path))
        finally:
            os.umask(old)
        os.chmod(path, 0o660)
        self.sock.listen(16)
        self.sock.setblocking(False)
        self._thread = threading.Thread(target=self._serve, name="pwdog-control", daemon=True)
        if start:
            self._thread.start()

    def start(self) -> None:
        """Start answering. The sensor binds first (to claim the socket) but
        starts the thread only after dropping capabilities: they are per
        thread, and a thread started earlier would keep them (ADR-0021)."""
        if not self._thread.is_alive():
            self._thread.start()

    def role(self, uid: int) -> str | None:
        if uid in self.admins:
            return ADMIN
        if uid in self.readers:
            return READ
        return None

    # ---- server thread

    def _serve(self) -> None:
        sel = selectors.DefaultSelector()
        sel.register(self.sock, selectors.EVENT_READ, None)
        conns: dict[int, _Conn] = {}
        try:
            while not self._stop.is_set():
                now = _now()
                for key, _ in sel.select(timeout=0.25):
                    if key.data is None:
                        self._accept(sel, conns, now)
                    else:
                        self._read(sel, conns, key.data, now)
                for c in [c for c in conns.values() if now - c.last > IDLE_TIMEOUT]:
                    self._drop(sel, conns, c)
        finally:
            for c in list(conns.values()):
                self._drop(sel, conns, c)
            sel.close()

    def _accept(self, sel: selectors.BaseSelector, conns: dict[int, _Conn], now: float) -> None:
        try:
            sock, _ = self.sock.accept()
        except (BlockingIOError, InterruptedError):
            return
        pid, uid, gid = peer_credentials(sock)
        role = self.role(uid)
        if role is None or len(conns) >= self.max_clients:
            why = "not authorised" if role is None else "too many clients"
            self.refused += 1
            self._queue_audit({"event": "control_refused", "uid": uid, "pid": pid,
                               "reason": why})  # fmt: skip
            _send_now(sock, {"ok": False, "error": why})
            sock.close()
            return
        sock.setblocking(False)
        conn = _Conn(sock, Peer(pid, uid, gid, role), last=now)
        conns[sock.fileno()] = conn
        sel.register(sock, selectors.EVENT_READ, conn)

    def _read(
        self, sel: selectors.BaseSelector, conns: dict[int, _Conn], c: _Conn, now: float
    ) -> None:
        try:
            chunk = c.sock.recv(MAX_LINE + 1)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            chunk = b""
        if not chunk:
            self._drop(sel, conns, c)
            return
        c.buf += chunk
        c.last = now
        while b"\n" in c.buf:
            line, c.buf = c.buf.split(b"\n", 1)
            c.requests += 1
            reply = self._handle_line(c.peer, line)
            if not _send_now(c.sock, reply) or c.requests >= MAX_REQUESTS_PER_CONN:
                self._drop(sel, conns, c)
                return
        if len(c.buf) > MAX_LINE:
            _send_now(c.sock, {"ok": False, "error": "request too long"})
            _drain(c.sock)  # closing with unread input would reset the reply away
            self._drop(sel, conns, c)

    def _handle_line(self, peer: Peer, line: bytes) -> dict[str, Any]:
        try:
            cmd, args = parse_request(line, peer.role)
        except PermissionError as exc:
            self._queue_audit({"event": "control_denied", "uid": peer.uid, "pid": peer.pid,
                               "reason": str(exc)})  # fmt: skip
            return {"ok": False, "error": str(exc)}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        req = Request(peer, cmd, args)
        try:
            self.pending.put_nowait(req)
        except queue.Full:
            return {"ok": False, "error": "sensor busy, try again"}
        if not req.done.wait(ANSWER_TIMEOUT):
            return {"ok": False, "error": "sensor did not answer in time"}
        return req.reply or {"ok": False, "error": "no answer"}

    def _drop(self, sel: selectors.BaseSelector, conns: dict[int, _Conn], c: _Conn) -> None:
        conns.pop(c.sock.fileno(), None)
        try:
            sel.unregister(c.sock)
        except (KeyError, ValueError):
            pass
        c.sock.close()

    def _queue_audit(self, rec: dict[str, Any]) -> None:
        try:
            self._audit_q.put_nowait(rec)
        except queue.Full:
            pass  # a refusal flood can't grow memory; the counter still counts

    # ---- sensor thread

    def serve_pending(self, handle: Callable[[Request], Any]) -> None:
        """Run queued requests on the caller's (the sensor's) thread."""
        while True:
            try:
                rec = self._audit_q.get_nowait()
            except queue.Empty:
                break
            self.audit(rec)
        while True:
            try:
                req = self.pending.get_nowait()
            except queue.Empty:
                return
            try:
                req.reply = {"ok": True, "data": handle(req)}
            except (ValueError, KeyError, LookupError) as exc:
                req.reply = {"ok": False, "error": str(exc)}
            req.done.set()

    def close(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=2)
        self.sock.close()
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def _now() -> float:
    return time.monotonic()


def _drain(sock: socket.socket, limit: int = 1 << 16) -> None:
    sock.setblocking(False)
    try:
        while limit > 0:
            chunk = sock.recv(min(limit, 4096))
            if not chunk:
                return
            limit -= len(chunk)
    except OSError:
        return


def _send_now(sock: socket.socket, reply: dict[str, Any]) -> bool:
    data = json.dumps(reply, separators=(",", ":"), default=str).encode()
    if len(data) > MAX_REPLY:
        data = b'{"ok":false,"error":"reply too large"}'
    try:
        sock.settimeout(2.0)  # a client that won't read can't hold the server
        sock.sendall(data + b"\n")
        sock.setblocking(False)
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------- client


def request(path: Path, cmd: str, args: dict[str, Any] | None = None,
            timeout: float = 10.0) -> dict[str, Any]:  # fmt: skip
    """Send one request and return the reply. Raises OSError if the sensor isn't there."""
    msg = {"v": PROTOCOL_VERSION, "cmd": cmd}
    if args:
        msg["args"] = args
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(path))
        try:
            s.sendall(json.dumps(msg).encode() + b"\n")
        except (BrokenPipeError, ConnectionResetError):
            pass  # refused at accept: the server already wrote why; read it below
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_REPLY + 1:
                raise ValueError("reply too large")
    reply = json.loads(buf)
    if not isinstance(reply, dict):
        raise ValueError("malformed reply")
    return reply
