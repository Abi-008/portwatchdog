"""Control channel: protocol validation, socket safety, peer-credential roles, CLI (Phase 8)."""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pwdog import control, ctl
from pwdog.config_manager import ConfigManager
from pwdog.control import ADMIN, READ, ControlError, ControlServer, parse_request, request
from pwdog.sensor import Live

NOBODY = 65534


def req(obj: Any) -> bytes:
    return json.dumps(obj).encode()


# ---------------------------------------------------------------- protocol


@pytest.mark.parametrize(
    "line,role,expect",
    [
        (req({"v": 1, "cmd": "status"}), READ, ("status", {})),
        (req({"v": 1, "cmd": "top"}), READ, ("top", {})),
        (req({"v": 1, "cmd": "top", "args": {"n": 5}}), READ, ("top", {"n": 5})),
        (req({"v": 1, "cmd": "profile", "args": {"ip": "10.10.10.20"}}), READ,
         ("profile", {"ip": "10.10.10.20"})),
        (req({"v": 1, "cmd": "profile", "args": {"ip": "::ffff:1"}}), READ,
         ("profile", {"ip": "::ffff:1"})),
        (req({"v": 1, "cmd": "reload"}), ADMIN, ("reload", {})),
    ],
)  # fmt: skip
def test_valid_requests(line: bytes, role: str, expect: tuple) -> None:
    assert parse_request(line, role) == expect


@pytest.mark.parametrize(
    "line,msg",
    [
        (b"x" * 5000, "too long"),
        (b"{not json", "not JSON"),
        (b"\xff\xfe", "not JSON"),
        (req([1, 2]), "JSON object"),
        (req({"cmd": "status"}), "protocol version"),
        (req({"v": 2, "cmd": "status"}), "protocol version"),
        (req({"v": 1, "cmd": "rm -rf /"}), "unknown command"),
        (req({"v": 1, "cmd": "status", "sudo": True}), "unknown field"),
        (req({"v": 1, "cmd": "status", "args": {"x": 1}}), "unknown argument"),
        (req({"v": 1, "cmd": "profile"}), "needs argument 'ip'"),
        (req({"v": 1, "cmd": "profile", "args": {"ip": "10.0.0.1; reboot"}}), "bad ip"),
        (req({"v": 1, "cmd": "top", "args": {"n": 10**9}}), "bad n"),
        (req({"v": 1, "cmd": "top", "args": {"n": True}}), "bad n"),
        (req({"v": 1, "cmd": "top", "args": []}), "args must be an object"),
    ],
)
def test_invalid_requests_are_refused_with_a_reason(line: bytes, msg: str) -> None:
    with pytest.raises(ValueError, match=msg):
        parse_request(line, ADMIN)


def test_admin_commands_need_admin() -> None:
    with pytest.raises(PermissionError, match="admin"):
        parse_request(req({"v": 1, "cmd": "reload"}), READ)


# ---------------------------------------------------------------- server


def handler(r: control.Request) -> Any:
    if r.cmd == "profile":
        raise LookupError(f"no profile for {r.args['ip']}")
    return {"cmd": r.cmd, "args": r.args, "uid": r.peer.uid, "role": r.peer.role}


def serve_in_background(srv: ControlServer) -> tuple[threading.Event, threading.Thread]:
    """A thread standing in for the sensor's main loop."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            srv.serve_pending(handler)
            stop.wait(0.02)

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return stop, t


@pytest.fixture
def server(tmp_path: Path) -> Iterator[ControlServer]:
    srv = ControlServer(tmp_path / "run" / "pwdog.sock", read_uids=(NOBODY,))
    stop, t = serve_in_background(srv)
    yield srv
    stop.set()
    t.join(2)
    srv.close()


def test_round_trip_runs_on_the_serving_thread(server: ControlServer) -> None:
    reply = request(server.path, "top", {"n": 3})
    assert reply == {"ok": True, "data": {"cmd": "top", "args": {"n": 3},
                                          "uid": os.geteuid(), "role": "admin"}}  # fmt: skip
    missing = request(server.path, "profile", {"ip": "10.9.9.9"})
    assert missing["ok"] is False and "no profile for 10.9.9.9" in missing["error"]


def test_socket_and_directory_are_private(server: ControlServer) -> None:
    assert stat.S_IMODE(os.stat(server.path).st_mode) == 0o660
    assert stat.S_ISSOCK(os.stat(server.path).st_mode)
    assert stat.S_IMODE(os.stat(server.path.parent).st_mode) == 0o750


def test_bad_lines_get_errors_and_the_connection_survives(server: ControlServer) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(server.path))
        f = s.makefile("rwb")
        for line in (b"garbage", req({"v": 1, "cmd": "nope"}), req({"v": 1, "cmd": "ping"})):
            f.write(line + b"\n")
            f.flush()
        replies = [json.loads(f.readline()) for _ in range(3)]
    assert [r["ok"] for r in replies] == [False, False, True]
    assert "not JSON" in replies[0]["error"]


def test_oversized_request_closes_the_connection(server: ControlServer) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(server.path))
        s.sendall(b"x" * (control.MAX_LINE + 10))
        reply = json.loads(s.makefile("rb").readline())
        assert reply == {"ok": False, "error": "request too long"}
        assert s.recv(10) == b""  # closed


def test_unanswered_request_times_out(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(control, "ANSWER_TIMEOUT", 0.2)
    srv = ControlServer(tmp_path / "s.sock")  # nobody calls serve_pending
    try:
        assert request(srv.path, "ping") == {"ok": False, "error": "sensor did not answer in time"}
    finally:
        srv.close()


def test_too_many_clients_are_refused(tmp_path: Path) -> None:
    srv = ControlServer(tmp_path / "s.sock", max_clients=1)
    try:
        first = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        first.connect(str(srv.path))
        first.sendall(b"\n")  # make sure the server has accepted it
        first.settimeout(5)
        first.makefile("rb").readline()
        reply = request(srv.path, "ping")
        assert reply == {"ok": False, "error": "too many clients"}
        first.close()
    finally:
        srv.close()


# ---------------------------------------------------------------- socket path safety


def test_stale_socket_is_replaced_but_a_live_one_refuses_start(tmp_path: Path) -> None:
    path = tmp_path / "s.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()  # file left behind, nobody listening
    srv = ControlServer(path)
    try:
        with pytest.raises(ControlError, match="already answering"):
            ControlServer(path)
    finally:
        srv.close()
    assert not path.exists()  # cleaned up on close


def test_refuses_to_replace_a_non_socket(tmp_path: Path) -> None:
    path = tmp_path / "s.sock"
    path.write_text("important")
    with pytest.raises(ControlError, match="not a socket"):
        ControlServer(path)
    assert path.read_text() == "important"


def test_refuses_a_directory_others_can_write(tmp_path: Path) -> None:
    d = tmp_path / "run"
    d.mkdir()
    d.chmod(0o777)
    with pytest.raises(ControlError, match="writable by others"):
        ControlServer(d / "s.sock")


def test_refuses_an_overlong_path(tmp_path: Path) -> None:
    with pytest.raises(ControlError, match="too long"):
        ControlServer(tmp_path / ("x" * 120) / "s.sock")


# ---------------------------------------------------------------- peer credentials


CLIENT = """
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(sys.argv[1])
except OSError as exc:
    print(json.dumps({"oserror": exc.errno})); sys.exit()
s.sendall(json.dumps({"v": 1, "cmd": sys.argv[2]}).encode() + b"\\n")
print(s.makefile("rb").readline().decode())
"""


def _as_user(uid: int, path: Path, cmd: str) -> dict:
    """Run a stdlib-only client as `uid` and return its reply."""
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", CLIENT, str(path), cmd],
        user=uid, group=uid, extra_groups=[], capture_output=True, text=True, timeout=10,
        cwd="/",
    )  # fmt: skip
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.fixture
def open_dir() -> Iterator[Path]:
    """A directory other users can traverse (pytest's tmp_path is under a 0700 dir)."""
    d = Path(tempfile.mkdtemp(prefix="pwdog-ctl-", dir="/tmp"))
    d.chmod(0o755)
    yield d
    shutil.rmtree(d, ignore_errors=True)


needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="switching users needs root")


@needs_root
def test_other_users_are_refused_by_file_permissions(open_dir: Path) -> None:
    srv = ControlServer(open_dir / "run" / "s.sock")
    try:
        assert _as_user(NOBODY, srv.path, "ping") == {"oserror": 13}  # EACCES: dir is 0750
    finally:
        srv.close()


@needs_root
def test_peer_credentials_decide_the_role(open_dir: Path) -> None:
    """Even if the file permissions were opened up, the kernel-reported uid decides."""
    audit: list[dict] = []
    srv = ControlServer(open_dir / "run" / "s.sock", audit=audit.append)
    (open_dir / "run").chmod(0o755)
    srv.path.chmod(0o666)
    stop, t = serve_in_background(srv)
    try:
        refused = _as_user(NOBODY, srv.path, "ping")
        assert refused == {"ok": False, "error": "not authorised"}
        srv.readers.add(NOBODY)
        assert _as_user(NOBODY, srv.path, "ping")["data"]["role"] == "read"
        denied = _as_user(NOBODY, srv.path, "reload")
        assert denied == {"ok": False, "error": "'reload' needs admin rights"}
        stop.wait(0.2)
        kinds = [(a["event"], a["uid"]) for a in audit]
        assert ("control_refused", NOBODY) in kinds and ("control_denied", NOBODY) in kinds
        assert srv.refused == 1
    finally:
        stop.set()
        t.join(2)
        srv.close()


# ---------------------------------------------------------------- reload


def test_reload_applies_live_sections_and_lists_the_rest(tmp_path: Path) -> None:
    path = tmp_path / "config.json"
    base = {"version": 1, "interface": "eth0", "allowlist": ["10.0.0.1/32"]}
    path.write_text(json.dumps(base))
    path.chmod(0o644)
    manager = ConfigManager(path)
    live = Live(manager.get_config())
    path.write_text(json.dumps(base | {"allowlist": ["10.0.0.2/32"],
                                       "flow_table": {"max_flows": 1024}}))  # fmt: skip
    result = live.reload(manager)
    assert result == {"applied": ["allowlist"], "restart_needed": ["flow_table"]}
    import ipaddress

    assert ipaddress.ip_address("10.0.0.2") in live.cfg.allowlist
    assert live.cfg.flow_table.max_flows == 65536  # not taken over until restart
    path.write_text('{"version": 1, "interface": "eth0", "mode": "chaos"}')
    with pytest.raises(ValueError, match="old one kept"):
        live.reload(manager)
    assert ipaddress.ip_address("10.0.0.2") in live.cfg.allowlist


# ---------------------------------------------------------------- CLI


def test_cli_against_a_server(server: ControlServer, capsys) -> None:
    assert ctl.main(["--socket", str(server.path), "--json", "top", "-n", "2"]) == 0
    assert json.loads(capsys.readouterr().out)["data"]["args"] == {"n": 2}
    assert ctl.main(["--socket", str(server.path), "profile", "10.1.1.1"]) == 1
    assert "no profile" in capsys.readouterr().out


def test_cli_without_a_sensor(tmp_path: Path, capsys) -> None:
    assert ctl.main(["--socket", str(tmp_path / "none.sock"), "status"]) == 2
    assert "no sensor is running" in capsys.readouterr().err


def test_cli_reaches_the_sensor_even_when_the_config_file_is_broken(
    server: ControlServer, tmp_path: Path, capsys
) -> None:
    """Lab, Phase 8: with one bad value in config.json, `ctl reload` failed
    in the client and never reached the sensor, so its "old config kept"
    answer and audit record never happened; `ctl status` failed too."""
    cfg = json.loads(Path("config/config.json").read_text())
    cfg["control"]["socket"] = str(server.path)
    cfg["flow_table"]["max_flows"] = -5  # invalid, but irrelevant to finding the socket
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps(cfg))
    assert ctl.main(["--config", str(broken), "--json", "status"]) == 0
    out = capsys.readouterr()
    assert json.loads(out.out)["data"]["cmd"] == "status"  # the request was sent
    assert "warning" in out.err and "max_flows" not in out.out
    assert ctl.socket_path(tmp_path / "missing.json") == Path("run/pwdog.sock")


def test_duplicate_sensor_stops_before_starting_the_loader(tmp_path: Path) -> None:
    """Lab, Phase 8: a second `make run` started the capability-holding loader
    against the live interface first, and was stopped only by the kernel's
    XDP EBUSY. The socket claim must come first, so the loader never runs."""
    from pwdog import sensor

    sock = tmp_path / "run" / "pwdog.sock"
    live = ControlServer(sock)  # "the sensor that is already running"
    ran = tmp_path / "loader-ran"
    fake_loader = tmp_path / "pwdog-loader"
    fake_loader.write_text(f"#!/bin/sh\ntouch {ran}\nsleep 5\n")
    fake_loader.chmod(0o755)
    cfg = json.loads(Path("config/config.json").read_text())
    cfg["control"]["socket"] = str(sock)
    cfg["logging"]["dir"] = str(tmp_path / "logs")
    cfg["profiler"]["enabled"] = False
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps(cfg))
    try:
        assert sensor.run(cfg_path, fake_loader) == 2
    finally:
        live.close()
    assert not ran.exists()  # the privileged helper was never started


def _status_reply(**extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "version": "0.1.0", "uptime": 5, "mode": "enforce", "interface": "ens160",
        "xdp_mode": "native", "local": ["10.10.10.10"], "packets": 0, "flows": 0,
        "alerts": 0, "profiles": 0, "high_risk": 0, "geoip": None, "log_errors": 0,
        "control_refused": 0, "alert_types": {}, "loader_stats": {},
    }  # fmt: skip
    return base | extra


def test_status_text_shows_enforcement() -> None:
    """Lab finding (Phase 9): `ctl status` hid every enforcement counter, so an
    operator could not tell from it that the sensor was blocking anyone."""
    enf = {"blocks": 4, "would_block": 0, "refused": 6, "unblocks": 2,
           "paused": False, "protected": 4}  # fmt: skip
    text = ctl._status(_status_reply(blocks_active=1, enforcement=enf))
    assert "enforcement: 1 active blocks  blocks 4  would_block 0  refused 6" in text
    assert "PAUSED" not in text
    paused = ctl._status(_status_reply(blocks_active=0, enforcement=enf | {"paused": True}))
    assert "PAUSED (ctl resume)" in paused
    assert "enforcement" not in ctl._status(_status_reply())  # older sensor: no line


def test_status_text_says_how_old_the_kernel_counters_are() -> None:
    """Lab finding (ADR-0023 run): status showed the answer to the previous
    stats request ("packets 5" beside 51218 seen). Counters are now polled,
    and status says their age."""
    text = ctl._status(_status_reply(loader_stats={"packets": 9}, loader_stats_age=2.4))
    assert "kernel counters (2s ago): packets 9" in text
    assert "kernel counters: packets 9" in ctl._status(_status_reply(loader_stats={"packets": 9}))


def test_status_text_shows_the_network_sandbox() -> None:
    """ADR-0023: the operator can see from `pwdog status` that the running
    service cannot open IP sockets."""
    assert "IP sockets refused" in ctl._status(_status_reply(ip_sockets_refused=True))
    assert "network sandbox: off" in ctl._status(_status_reply(ip_sockets_refused=False))
    assert "network sandbox" not in ctl._status(_status_reply())  # older sensor


@pytest.mark.parametrize("alerts_only", [False, True])
def test_alerts_only_keeps_per_connection_records_off_stdout(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    alerts_only: bool,
) -> None:
    """Lab finding (Phase 10): the service runs --alerts-only and its stdout is
    the journal, yet every inbound TCP connection printed a `verified` line
    (9981 of 10041 journal lines in one harness run). A connection flood would
    hit journald's rate limit and drop the alert lines with it."""
    from pwdog import privdrop, sensor

    # In-process run: as root, the sensor would drop the capabilities of the
    # whole pytest process (ADR-0021) and later tests would run powerless.
    monkeypatch.setattr(privdrop, "holds_any", lambda sets=None: False)
    fake_loader = tmp_path / "pwdog-loader"
    fake_loader.write_text(
        "#!/bin/sh\n"
        'echo \'{"kind":"ready","mode":"native","ifindex":1}\'\n'
        'echo \'{"kind":"verified","ts_ns":1000,"src":"127.0.0.1","sport":40000,'
        '"dst":"127.0.0.1","dport":8080}\'\n'
        "sleep 1\n"
    )
    fake_loader.chmod(0o755)
    cfg = json.loads(Path("config/config.json").read_text())
    cfg["interface"] = "lo"
    cfg["control"]["enabled"] = False
    cfg["logging"]["dir"] = str(tmp_path / "logs")
    cfg["profiler"]["enabled"] = False
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps(cfg))
    sensor.run(cfg_path, fake_loader, packets=not alerts_only)
    events = [json.loads(line)["event"] for line in capsys.readouterr().out.splitlines()]
    assert "started" in events
    assert ("verified" in events) is not alerts_only


def test_every_emitted_record_carries_one_wall_time(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Phase 9 follow-up: block decisions on the connection-bound path went to
    stdout without a wall time (only the database stamped one), so the journal
    could not line a block up with the attack. emit() now stamps it once."""
    from pwdog import sensor

    seen: list[dict[str, object]] = []

    class FakeLog:
        def write(self, record: dict[str, object]) -> None:
            seen.append(record)

    monkeypatch.setattr(sensor, "_event_log", FakeLog())
    monkeypatch.setattr(sensor.time, "time", lambda: 1_800_000_000.12345)
    caller = {"event": "block", "src": "10.10.10.20"}
    sensor.emit(caller)
    sensor.emit({"event": "block", "src": "10.10.10.20", "wall": 5.0})  # caller's time wins
    out = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert out[0]["wall"] == 1_800_000_000.123 and seen[0]["wall"] == out[0]["wall"]
    assert out[1]["wall"] == 5.0 and seen[1]["wall"] == 5.0
    assert "wall" not in caller  # the caller's dict is not mutated


def test_cli_shows_manual_blocks_as_not_offences(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    replies = {
        "block": {"src": "10.10.10.20", "ttl": 1200, "offence": 0, "prior_offences": 1},
        "blocks": [
            {"ip": "10.10.10.20", "ttl": 600, "since": 1.0, "by": "auto", "offence": 2,
             "remaining": 500},
            {"ip": "10.10.10.30", "ttl": 60, "since": 1.0, "by": "uid 0 pid 1", "offence": 0,
             "remaining": 50},
        ],
    }  # fmt: skip
    monkeypatch.setattr(ctl, "request", lambda path, cmd, payload: {"ok": True,
                                                                    "data": replies[cmd]})
    sock = str(tmp_path / "s")
    assert ctl.main(["--socket", sock, "block", "10.10.10.20"]) == 0
    assert "not counted as an offence; 1 prior automatic" in capsys.readouterr().out
    assert ctl.main(["--socket", sock, "blocks"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "offence 2" in lines[0] and "manual" in lines[1] and "offence" not in lines[1]


def test_status_shows_udp_egress_state() -> None:
    """ADR-0024: an operator must see when UDP detection is off."""
    on = ctl._status(_status_reply(egress="tcx", udp_datagrams=5, udp_unreachables=2))
    assert "udp: 5 datagrams  2 port-unreachables sent" in on
    off = ctl._status(_status_reply(egress="off"))
    assert "udp: detection OFF" in off
    assert "udp:" not in ctl._status(_status_reply())  # older sensor: no line
