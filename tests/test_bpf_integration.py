"""End-to-end tests of the XDP program, the loader and the Python ingest side.

These load real BPF programs into the running kernel, so they need root (or
the three capabilities) and a built loader. They build a private two-namespace
network so nothing touches the host's real interfaces:

    netns pwt-sensor  vs0 10.199.0.10  <-- veth -->  va0 10.199.0.20  netns pwt-attacker
         (XDP + loader here)                          (frames crafted here)

Run with:  make bpf && sudo .venv/bin/python -m pytest tests/test_bpf_integration.py
Skipped automatically when not root or when the loader isn't built.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from pwdog.ingest import ControlEvent, Event, Loader, LocalEvent, PacketEvent, VerifiedEvent

ROOT = Path(__file__).resolve().parents[1]
LOADER = ROOT / "build" / "bpf" / "pwdog-loader"
SENDER = ROOT / "tests" / "bpf_send.py"
NS_S, NS_A = "pwt-sensor", "pwt-attacker"
SENSOR_IP, ATTACKER_IP = "10.199.0.10", "10.199.0.20"
ATTACKER = ipaddress.ip_address(ATTACKER_IP)

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or not LOADER.exists() or not shutil.which("ip"),
    reason="needs root, iproute2 and a built loader (make bpf)",
)


def sh(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, check=check, timeout=30)


@pytest.fixture(scope="module")
def lab(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, str]]:
    for ns in (NS_S, NS_A):
        sh("ip", "netns", "del", ns, check=False)
        sh("ip", "netns", "add", ns)
    sh("ip", "link", "add", "vs0", "netns", NS_S, "type", "veth", "peer", "name", "va0",
       "netns", NS_A)
    sh("ip", "-n", NS_S, "addr", "add", f"{SENSOR_IP}/24", "dev", "vs0")
    sh("ip", "-n", NS_A, "addr", "add", f"{ATTACKER_IP}/24", "dev", "va0")
    for ns, dev in ((NS_S, "vs0"), (NS_A, "va0")):
        sh("ip", "-n", ns, "link", "set", dev, "up")
        sh("ip", "-n", ns, "link", "set", "lo", "up")
    # veth native XDP needs the peer to have an XDP program or GRO; generic
    # fallback is fine for the test either way. Pull the sensor MAC for framing.
    link = json.loads(sh("ip", "-n", NS_S, "-j", "link", "show", "vs0").stdout)[0]
    wrapper = tmp_path_factory.mktemp("bin") / "loader-in-netns"
    wrapper.write_text(f'#!/bin/sh\nexec ip netns exec {NS_S} "{LOADER}" "$@"\n')
    wrapper.chmod(0o755)
    yield {"mac": link["address"], "loader": str(wrapper)}
    for ns in (NS_S, NS_A):
        sh("ip", "netns", "del", ns, check=False)


@pytest.fixture
def loader(lab: dict[str, str]) -> Iterator[Loader]:
    with Loader(lab["loader"], "vs0") as ld:
        yield ld


def send(lab: dict[str, str], flags: str, dport: int = 80, *extra: str) -> None:
    sh("ip", "netns", "exec", NS_A, sys.executable, str(SENDER), "va0", lab["mac"],
       ATTACKER_IP, SENSOR_IP, str(dport), flags, *extra)


def collect(ld: Loader, seconds: float = 1.0) -> list[Event]:
    out: list[Event] = []
    deadline = time.monotonic() + seconds
    for ev in ld.events(timeout=0.1):
        if ev is not None:
            out.append(ev)
        if time.monotonic() > deadline:
            return out
    return out


def packets(events: list[Event]) -> list[PacketEvent]:
    return [e for e in events if isinstance(e, PacketEvent) and e.packet.src == ATTACKER]


def stats(ld: Loader) -> dict[str, object]:
    ld.request_stats()
    for ev in collect(ld, 1.0):
        if isinstance(ev, ControlEvent) and ev.kind == "stats":
            return ev.data
    raise AssertionError("no stats reply")


def test_reports_syn_fin_null_xmas_ack_probes(lab: dict[str, str], loader: Loader) -> None:
    assert loader.mode in {"native", "generic"}
    send(lab, "0x02,0x01,0x00,0x29,0x10", 443)
    got = packets(collect(loader))
    assert [p.packet.flags for p in got] == [0x02, 0x01, 0x00, 0x29, 0x10]
    first = got[0]
    assert first.packet.dport == 443 and first.packet.sport == 40000
    assert first.ttl == 64 and first.ip_id == 4242 and first.window == 1024
    assert str(first.packet.dst) == SENSOR_IP


def test_loader_holds_no_capabilities_after_attach(loader: Loader) -> None:
    status = Path(f"/proc/{loader.proc.pid}/status").read_text()
    caps = {k: v.strip() for k, v in (ln.split(":", 1) for ln in status.splitlines() if ":" in ln)}
    for field in ("CapEff", "CapPrm", "CapAmb"):
        assert int(caps[field], 16) == 0, f"{field}={caps[field]}"
    assert caps["NoNewPrivs"] == "1"


def test_block_drops_then_unblock_restores(lab: dict[str, str], loader: Loader) -> None:
    loader.block(ATTACKER_IP, 60)
    acks = [e for e in collect(loader, 0.5) if isinstance(e, ControlEvent) and e.kind == "ack"]
    assert acks and acks[0].data["cmd"] == "block"
    before = int(stats(loader)["block_drops"])
    send(lab, "0x02", 22)
    assert packets(collect(loader)) == []  # dropped in the driver, never reported
    assert int(stats(loader)["block_drops"]) == before + 1

    loader.unblock(ATTACKER_IP)
    collect(loader, 0.3)
    send(lab, "0x02", 22)
    assert len(packets(collect(loader))) == 1


def test_block_expires_by_itself(lab: dict[str, str], loader: Loader) -> None:
    loader.block(ATTACKER_IP, 1)
    collect(loader, 0.3)
    send(lab, "0x02", 23)
    assert packets(collect(loader, 0.5)) == []
    events = collect(loader, 2.5)  # past the TTL: the loader sweeps and reports it
    assert any(isinstance(e, ControlEvent) and e.kind == "expired" for e in events)
    send(lab, "0x02", 23)
    assert len(packets(collect(loader))) == 1


def test_malformed_ihl_is_counted_not_reported(lab: dict[str, str], loader: Loader) -> None:
    before = int(stats(loader)["malformed"])
    send(lab, "0x02", 80, "--ihl", "4")  # IHL below the 20-byte minimum
    assert packets(collect(loader)) == []
    assert int(stats(loader)["malformed"]) == before + 1


def test_non_first_fragment_is_counted(lab: dict[str, str], loader: Loader) -> None:
    before = int(stats(loader)["fragments"])
    send(lab, "0x02", 80, "--frag-offset", "8")
    assert packets(collect(loader)) == []
    assert int(stats(loader)["fragments"]) == before + 1


def test_completed_handshake_is_verified_by_the_kernel(loader: Loader) -> None:
    server = subprocess.Popen(  # a real listener in the sensor namespace
        ["ip", "netns", "exec", NS_S, sys.executable, "-c",
         "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,"
         "socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',8080));s.listen();"
         "c,_=s.accept();time.sleep(0.5)"],
    )
    try:
        time.sleep(0.5)
        sh("ip", "netns", "exec", NS_A, sys.executable, "-c",
           f"import socket;socket.create_connection(('{SENSOR_IP}',8080),timeout=3).close()")
        events = collect(loader, 1.5)
    finally:
        server.kill()
        server.wait()
    verified = [e for e in events if isinstance(e, VerifiedEvent)]
    assert len(verified) == 1
    v = verified[0]
    assert v.src == ATTACKER and v.dport == 8080 and str(v.dst) == SENSOR_IP


def test_syn_to_closed_port_is_not_verified(lab: dict[str, str], loader: Loader) -> None:
    send(lab, "0x02", 9)  # nothing listens on 9: kernel answers RST, never ESTABLISHED
    assert not [e for e in collect(loader) if isinstance(e, VerifiedEvent)]


def test_killing_the_loader_detaches_xdp(lab: dict[str, str]) -> None:
    """Fail open: SIGKILL gives no chance to clean up, yet the BPF link goes
    with the process, so XDP and every block disappear with it."""
    ld = Loader(lab["loader"], "vs0")
    ld.block(ATTACKER_IP, 3600)
    collect(ld, 0.3)
    assert "xdp" in sh("ip", "-n", NS_S, "link", "show", "vs0").stdout
    ld.proc.kill()
    ld.proc.wait()
    time.sleep(0.3)
    assert "xdp" not in sh("ip", "-n", NS_S, "link", "show", "vs0").stdout


def test_outbound_connection_is_reported_as_local(loader: Loader) -> None:
    """We connect out from the sensor namespace: the kernel's SYN_SENT ->
    ESTABLISHED event tells the flow table the replies are ours."""
    server = subprocess.Popen(
        ["ip", "netns", "exec", NS_A, sys.executable, "-c",
         "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,"
         "socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',9090));s.listen();"
         "c,_=s.accept();time.sleep(0.5)"],
    )
    try:
        time.sleep(0.5)
        sh("ip", "netns", "exec", NS_S, sys.executable, "-c",
           f"import socket;socket.create_connection(('{ATTACKER_IP}',9090),timeout=3).close()")
        events = collect(loader, 1.5)
    finally:
        server.kill()
        server.wait()
    local = [e for e in events if isinstance(e, LocalEvent)]
    assert len(local) == 1
    assert local[0].peer == ATTACKER and local[0].pport == 9090
    assert not [e for e in events if isinstance(e, VerifiedEvent)]


def test_sensor_raises_xmas_scan_alert_end_to_end(lab: dict[str, str], tmp_path: Path) -> None:
    """The whole pipeline: crafted Xmas probes -> XDP -> loader -> sensor -> alert."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "interface": "vs0"}))
    cfg.chmod(0o644)
    sensor = subprocess.Popen(
        [sys.executable, "-m", "pwdog.sensor", "--config", str(cfg),
         "--loader", lab["loader"], "--alerts-only"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        time.sleep(1.5)  # loader attach
        for port in range(1000, 1012):
            send(lab, "0x29", port)
        time.sleep(1.0)
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
    records = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    alerts = [r for r in records if r.get("event") == "alert"]
    assert len(alerts) == 1, out + err
    a = alerts[0]
    assert a["type"] == "xmas_scan" and a["src"] == ATTACKER_IP
    assert a["distinct_ports"] == 10 and a["allowlisted"] is False
