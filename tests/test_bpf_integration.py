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
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pwdog.ingest import (
    ControlEvent,
    Event,
    FragmentEvent,
    Loader,
    LocalEvent,
    PacketEvent,
    PayloadEvent,
    UdpEvent,
    UnreachEvent,
    VerifiedEvent,
)
from pwdog.sensor import STATS_POLL

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bpf_send import (  # noqa: E402
    ipv4_fragment,
    ipv4_packet,
    ipv6_packet,
    tcp_header,
    tcp_segment,
    udp_datagram,
)

ROOT = Path(__file__).resolve().parents[1]
LOADER = ROOT / "build" / "bpf" / "pwdog-loader"
SENDER = ROOT / "tests" / "bpf_send.py"
NS_S, NS_A = "pwt-sensor", "pwt-attacker"
SENSOR_IP, ATTACKER_IP = "10.199.0.10", "10.199.0.20"
ATTACKER = ipaddress.ip_address(ATTACKER_IP)
HAS_IPV6 = Path("/proc/sys/net/ipv6").exists()  # some cloud kernels are built without it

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
    # The kernel rate-limits ICMP errors per destination (about 1/s after a
    # burst of a few). These tests count port-unreachables exactly, so the
    # sensor namespace turns that off; real hosts keep it, and the detector
    # treats ICMP as a sample (ADR-0024).
    sh("ip", "netns", "exec", NS_S, "sysctl", "-qw", "net.ipv4.icmp_ratelimit=0")
    if HAS_IPV6:
        sh("ip", "netns", "exec", NS_S, "sysctl", "-qw", "net.ipv6.icmp.ratelimit=0")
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


def test_non_first_fragment_is_reported_not_parsed(lab: dict[str, str], loader: Loader) -> None:
    before = int(stats(loader)["fragments"])
    send(lab, "0x02", 80, "--frag-offset", "8")  # offset field 8 = byte 64, last piece
    events = collect(loader)
    assert packets(events) == []
    frags = fragments(events)
    assert [(f.offset, f.more, f.length) for f in frags] == [(64, False, 20)]
    assert int(stats(loader)["fragments"]) == before + 1


def send_frames(lab: dict[str, str], *frames: bytes) -> None:
    mac = bytes.fromhex(lab["mac"].replace(":", ""))
    sh("ip", "netns", "exec", NS_A, sys.executable, str(SENDER), "va0", "--frames",
       ",".join((mac + f).hex() for f in frames))


def fragments(events: list[Event]) -> list[FragmentEvent]:
    return [e for e in events if isinstance(e, FragmentEvent) and e.src == ATTACKER]


def tiny_pieces(dport: int, flags: int = 0x02, ip_id: int = 7777) -> list[bytes]:
    """A TCP header cut into 8-byte fragments, as `nmap -f` sends it."""
    tcp = tcp_header(40000, dport, flags)
    return [ipv4_fragment(ATTACKER_IP, SENSOR_IP, tcp[o:o + 8], o, o + 8 < len(tcp), ip_id)
            for o in range(0, len(tcp), 8)]


def test_tiny_fragments_are_reported_and_padding_is_not_tcp(
    lab: dict[str, str], loader: Loader
) -> None:
    """The first piece is 8 bytes; Ethernet pads the frame to 60. The old parser
    read the padding as TCP flags. Now every piece is a fragment event."""
    send_frames(lab, *tiny_pieces(3389))
    events = collect(loader)
    assert packets(events) == []
    frags = fragments(events)
    assert [(f.offset, f.length, f.more) for f in frags] == [(0, 8, True), (8, 8, True),
                                                              (16, 4, False)]
    tcp = tcp_header(40000, 3389, 0x02)
    assert b"".join(f.data for f in frags) == tcp
    assert {f.frag_id for f in frags} == {7777} and {f.proto for f in frags} == {6}


def test_ipv6_tcp_behind_extension_headers_is_parsed(lab: dict[str, str], loader: Loader) -> None:
    before = int(stats(loader)["ipv6_ext"])
    frame = ipv6_packet("fd00::20", "fd00::10", [(0, b"\x00" * 4), (60, b"\x00" * 4)],
                        tcp_header(40001, 8443, 0x29))
    send_frames(lab, frame)
    got = [e for e in collect(loader) if isinstance(e, PacketEvent)
           and str(e.packet.src) == "fd00::20"]
    assert len(got) == 1
    assert got[0].packet.dport == 8443 and got[0].packet.flags == 0x29
    assert got[0].frag & 0x4  # PWDOG_FRAG_EXT
    assert int(stats(loader)["ipv6_ext"]) == before + 1


def test_ipv6_fragment_header_is_reported(lab: dict[str, str], loader: Loader) -> None:
    tcp = tcp_header(40002, 22, 0x02)
    body = b"\x00" + struct.pack("!HI", (0 << 3) | 1, 0xDEADBEEF)  # offset 0, M=1
    send_frames(lab, ipv6_packet("fd00::20", "fd00::10", [(44, body)], tcp[:8]))
    frags = [e for e in collect(loader) if isinstance(e, FragmentEvent)
             and str(e.src) == "fd00::20"]
    assert len(frags) == 1
    f = frags[0]
    assert (f.frag_id, f.offset, f.length, f.more, f.proto) == (0xDEADBEEF, 0, 8, True, 6)
    assert f.data == tcp[:8]


def test_overlong_extension_chain_is_malformed(lab: dict[str, str], loader: Loader) -> None:
    before = int(stats(loader)["malformed"])
    chain = [(60, b"\x00" * 4)] * 7
    send_frames(lab, ipv6_packet("fd00::20", "fd00::10", chain, tcp_header(40003, 80, 0x02)))
    assert [e for e in collect(loader) if isinstance(e, PacketEvent)
            and str(e.packet.src) == "fd00::20"] == []
    assert int(stats(loader)["malformed"]) == before + 1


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
    sock = tmp_path / "run" / "pwdog.sock"
    cfg.write_text(json.dumps({"version": 1, "interface": "vs0",
                               "logging": {"dir": str(tmp_path / "logs")},
                               "control": {"socket": str(sock)}}))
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
        # Phase 8: ask the running sensor over its control socket.
        from pwdog.control import request

        status = request(sock, "status")["data"]
        assert status["alerts"] == 1 and status["alert_types"] == {"xmas_scan": 1}
        assert status["interface"] == "vs0" and status["profiles"] == 1
        (top,) = request(sock, "top", {"n": 5})["data"]
        assert top["ip"] == ATTACKER_IP and top["reputation"] == "medium"
        prof = request(sock, "profile", {"ip": ATTACKER_IP})["data"]
        assert prof["scan_counts"] == {"xmas_scan": 1}
        assert request(sock, "reload")["data"] == {"applied": [], "restart_needed": []}
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
    records = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    alerts = [r for r in records if r.get("event") == "alert"]
    assert len(alerts) == 1, out + err
    a = alerts[0]
    assert a["type"] == "xmas_scan" and a["src"] == ATTACKER_IP
    assert a["distinct_ports"] == 10 and a["allowlisted"] is False
    # Phase 6: the alert carries its source's profile verdict, and the first
    # medium alert of a new type (15 x 2 = 30) lifts the source to medium.
    assert a["threat_score"] == 30.0 and a["reputation"] == "medium"
    assert a["identity"] == "unverified"  # crafted probes: no handshake, spoofable
    changes = [r for r in records if r.get("event") == "reputation"]
    assert [(c["src"], c["from"], c["to"]) for c in changes] == [(ATTACKER_IP, "low", "medium")]
    store = json.loads((tmp_path / "logs" / "attacker_profiles.json").read_text())
    (prof,) = store["profiles"]
    assert prof["ip"] == ATTACKER_IP and prof["scan_counts"] == {"xmas_scan": 1}
    assert prof["geo"] == {"scope": "private"}
    # Phase 5: the same alert is persisted, classified and hash-chained.
    import sqlite3

    from pwdog.logger import verify_chain

    db = sqlite3.connect(tmp_path / "logs" / "logs.db")
    rows = db.execute("SELECT type, severity FROM events WHERE category = 'scan'").fetchall()
    assert rows == [("xmas_scan", "medium"), ("reputation_change", "medium")]
    assert {r[0] for r in db.execute("SELECT type FROM events")} >= {
        "started", "stopped", "control_listening", "config_reload",
    }  # fmt: skip
    assert not sock.exists()  # removed at shutdown
    assert verify_chain(db)[0]
    scans = (tmp_path / "logs" / "detected_scans.log").read_text().splitlines()
    assert [json.loads(line).get("type", "reputation") for line in scans] == [
        "xmas_scan",
        "reputation",
    ]


def test_sensor_sees_through_fragment_evasion_end_to_end(
    lab: dict[str, str], tmp_path: Path
) -> None:
    """nmap -f style SYN probes: tiny_fragment alert, and the SYNs hidden in the
    pieces are rebuilt and still trip signature detection. Then one datagram
    whose second piece overlaps the first: fragment_overlap."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "interface": "vs0",
                               "logging": {"dir": str(tmp_path / "logs")},
                               "control": {"socket": str(tmp_path / "ctl.sock")}}))
    cfg.chmod(0o644)
    sensor = subprocess.Popen(
        [sys.executable, "-m", "pwdog.sensor", "--config", str(cfg),
         "--loader", lab["loader"], "--alerts-only"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        time.sleep(1.5)
        pieces = [p for i, port in enumerate(range(2000, 2012))
                  for p in tiny_pieces(port, 0x02, ip_id=100 + i)]
        send_frames(lab, *pieces)
        data = b"A" * 16
        send_frames(
            lab,
            ipv4_fragment(ATTACKER_IP, SENSOR_IP, data, 0, True, ip_id=999, proto=17),
            ipv4_fragment(ATTACKER_IP, SENSOR_IP, data, 8, False, ip_id=999, proto=17),
        )
        time.sleep(1.0)
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
    alerts = [r for r in (json.loads(x) for x in out.splitlines() if x.startswith("{"))
              if r.get("event") == "alert"]
    first_seen = list(dict.fromkeys(a["type"] for a in alerts))
    assert first_seen == ["tiny_fragment", "syn_scan", "fragment_overlap"], out + err
    tiny = [a for a in alerts if a["type"] == "tiny_fragment"]
    # alert on the first, then each time the count doubles: 1, 2, 4, 8 of 12
    assert [a["datagrams"] for a in tiny] == [1, 2, 4, 8]
    assert tiny[0]["sample_ports"] == [2000]
    syn = [a for a in alerts if a["type"] == "syn_scan"]
    assert len(syn) == 1 and syn[0]["via_fragments"] is True and syn[0]["distinct_ports"] == 10


# ------------------------------------------------------------- Phase 4 payloads


@pytest.fixture
def app_loader(lab: dict[str, str]) -> Iterator[Loader]:
    with Loader(lab["loader"], "vs0", tcp_ports=(53, 80), udp_ports=(53,)) as ld:
        yield ld


def payloads(events: list[Event]) -> list[PayloadEvent]:
    return [e for e in events if isinstance(e, PayloadEvent) and e.src == ATTACKER]


AXFR = bytes.fromhex("123400000001000000000000036c6162056c6f63616c0000fc0001")


def test_udp_payload_only_for_watched_ports(lab: dict[str, str], app_loader: Loader) -> None:
    send_frames(lab, ipv4_packet(ATTACKER_IP, SENSOR_IP, 17, udp_datagram(5000, 53, AXFR)),
                ipv4_packet(ATTACKER_IP, SENSOR_IP, 17, udp_datagram(5000, 54, AXFR)))
    got = payloads(collect(app_loader))
    assert [(p.proto, p.dport, p.data) for p in got] == [(17, 53, AXFR)]


def test_tcp_payload_first_two_segments_per_flow(lab: dict[str, str], app_loader: Loader) -> None:
    segs = [tcp_segment(41000, 80, f"GET /{i} HTTP/1.1\r\n\r\n".encode(), seq=100 * i)
            for i in range(4)]
    other = tcp_segment(41001, 80, b"GET /other HTTP/1.1\r\n\r\n")
    send_frames(lab, *(ipv4_packet(ATTACKER_IP, SENSOR_IP, 6, t) for t in segs + [other]))
    got = payloads(collect(app_loader))
    assert [p.data.split(b" ")[1] for p in got] == [b"/0", b"/1", b"/other"]
    assert [p.seq for p in got[:2]] == [0, 100]


def test_new_connection_on_a_reused_port_is_reported_again(
    lab: dict[str, str], app_loader: Loader
) -> None:
    """Lab, Phase 11: Kali's ephemeral ports wrapped after ~28k connections; the
    core `spoof` request reused port 44474, whose earlier connections had used
    up the 2-segment budget, so the X-Forwarded-For request never reached the
    detector. A SYN (no ACK) starts a new connection and resets the count."""
    seg = [tcp_segment(41010, 80, f"GET /{i} HTTP/1.1\r\n\r\n".encode(), seq=100 * i)
           for i in range(4)]  # fmt: skip
    syn = tcp_segment(41010, 80, b"", flags=0x02)
    synack = tcp_segment(41010, 80, b"", flags=0x12)  # not a new connection
    frames = [syn, seg[0], seg[1], seg[2], synack, syn, seg[3]]
    send_frames(lab, *(ipv4_packet(ATTACKER_IP, SENSOR_IP, 6, t) for t in frames))
    got = payloads(collect(app_loader))
    assert [p.data.split(b" ")[1] for p in got] == [b"/0", b"/1", b"/3"]


def test_short_payload_excludes_ethernet_padding(lab: dict[str, str], app_loader: Loader) -> None:
    send_frames(lab, ipv4_packet(ATTACKER_IP, SENSOR_IP, 6, tcp_segment(41002, 80, b"G")))
    got = payloads(collect(app_loader))
    assert [(p.data, p.length) for p in got] == [(b"G", 1)]


def test_long_payload_is_capped_at_512(lab: dict[str, str], app_loader: Loader) -> None:
    body = b"GET /" + b"a" * 1200 + b" HTTP/1.1\r\n\r\n"
    send_frames(lab, ipv4_packet(ATTACKER_IP, SENSOR_IP, 6, tcp_segment(41003, 80, body)))
    got = payloads(collect(app_loader))
    assert len(got) == 1 and got[0].data == body[:512] and got[0].length == len(body)


def test_loader_rejects_bad_port_lists(lab: dict[str, str]) -> None:
    for bad in ("0", "53,", "70000", "a", ",".join(["1"] * 33)):
        r = subprocess.run([lab["loader"], "--iface", "vs0", "--tcp-ports", bad],
                           capture_output=True, text=True, timeout=10, check=False)
        assert r.returncode == 2 and "usage" in r.stderr, bad


def test_sensor_raises_dns_and_http_recon_end_to_end(lab: dict[str, str], tmp_path: Path) -> None:
    """Runs inside the sensor namespace so 10.199.0.10 is a local address."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "interface": "vs0",
                               "logging": {"dir": str(tmp_path / "logs")},
                               "control": {"socket": str(tmp_path / "ctl.sock")}}))
    cfg.chmod(0o644)
    sensor = subprocess.Popen(
        ["ip", "netns", "exec", NS_S, sys.executable, "-m", "pwdog.sensor", "--config",
         str(cfg), "--loader", str(LOADER), "--alerts-only"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        time.sleep(1.5)
        nikto = (b"GET /.git/HEAD HTTP/1.1\r\nHost: x\r\n"
                 b"User-Agent: Mozilla/5.00 (Nikto/2.5.0) (Evasions:None)\r\n\r\n")
        send_frames(lab, ipv4_packet(ATTACKER_IP, SENSOR_IP, 17, udp_datagram(5000, 53, AXFR)),
                    ipv4_packet(ATTACKER_IP, SENSOR_IP, 6, tcp_segment(42000, 8080, nikto)))
        time.sleep(1.0)
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
    alerts = [r for r in (json.loads(x) for x in out.splitlines() if x.startswith("{"))
              if r.get("event") == "alert"]
    assert [a["type"] for a in alerts] == ["dns_zone_transfer", "http_scanner_ua"], out + err
    assert alerts[0]["query"] == "lab.local AXFR"
    assert alerts[1]["samples"] == ["nikto"] and alerts[1]["path"] == "/.git/HEAD"


def _enforce_sensor(tmp_path: Path, allow: list[str] | None = None) -> tuple[Any, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg = tmp_path / "config.json"
    sock = tmp_path / "ctl.sock"
    cfg.write_text(json.dumps({"version": 1, "interface": "vs0", "mode": "enforce",
                               "allowlist": allow or [],
                               "logging": {"dir": str(tmp_path / "logs")},
                               "control": {"socket": str(sock)},
                               "enforcement": {"base_ttl": 30}}))  # fmt: skip
    cfg.chmod(0o644)
    sensor = subprocess.Popen(
        ["ip", "netns", "exec", NS_S, sys.executable, "-m", "pwdog.sensor", "--config",
         str(cfg), "--loader", str(LOADER), "--alerts-only"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip
    time.sleep(1.5)
    return sensor, sock


LISTENER = ("import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,"
            "socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',8080));s.listen(16);"
            "[s.accept()[0].close() for _ in range(16)]")  # fmt: skip


def _connects(timeout: float = 2.0) -> bool:
    """Can the attacker namespace open a TCP connection to the sensor's 8080?"""
    res = sh("ip", "netns", "exec", NS_A, sys.executable, "-c",
             f"import socket;socket.create_connection(('{SENSOR_IP}',8080),"
             f"timeout={timeout}).close()", check=False)  # fmt: skip
    return res.returncode == 0


def _attack(lab: dict[str, str]) -> None:
    """invalid flags (high, 60) + an Xmas scan (medium, 30): threat score 90."""
    send(lab, "0x03", 1)  # SYN+FIN
    for port in range(2000, 2012):
        send(lab, "0x29", port)


HTTP_LISTENER = ("import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,"
                 "socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',8080));s.listen(16)\n"
                 "for _ in range(32):\n c=s.accept()[0];c.settimeout(2)\n"
                 " try:\n  c.recv(4096);c.sendall(b'HTTP/1.1 404 Not Found\\r\\n"
                 "Content-Length: 0\\r\\n\\r\\n')\n except OSError:\n  pass\n"
                 " c.close()")  # fmt: skip

RECON = ("/.git/HEAD", "/.env", "/wp-admin/", "/phpmyadmin/")


def _http_get(path: str, ua: str = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None)") -> bool:
    """One real HTTP request over a real TCP connection from the attacker namespace."""
    req = f"GET {path} HTTP/1.1\\r\\nHost: target\\r\\nUser-Agent: {ua}\\r\\n\\r\\n"
    res = sh("ip", "netns", "exec", NS_A, sys.executable, "-c",
             f"import socket;c=socket.create_connection(('{SENSOR_IP}',8080),timeout=2);"
             f"c.sendall(b'{req}');c.recv(4096);c.close()", check=False)  # fmt: skip
    return res.returncode == 0


def test_enforce_ignores_forged_scans_from_a_verified_address(
    lab: dict[str, str], tmp_path: Path
) -> None:
    """Lab finding (ADR-0020 amendment): the address is verified by a real
    handshake, but the high-risk scans are crafted packets anyone could forge
    with that source. Proven identity + unproven evidence must not block."""
    from pwdog.control import request

    server = subprocess.Popen(["ip", "netns", "exec", NS_S, sys.executable, "-c", LISTENER])
    sensor, sock = _enforce_sensor(tmp_path)
    try:
        time.sleep(0.3)
        assert _connects()  # the address is now proven
        time.sleep(0.5)
        _attack(lab)  # 90 points of forgeable evidence
        for i, path in enumerate(RECON):  # web recon in crafted segments, no connection
            req = f"GET {path} HTTP/1.1\r\nHost: x\r\nUser-Agent: Nikto/2.5.0\r\n\r\n"
            send_frames(lab, ipv4_packet(ATTACKER_IP, SENSOR_IP, 6,
                                         tcp_segment(43000 + i, 8080, req.encode())))
        time.sleep(1.0)
        prof = request(sock, "profile", {"ip": ATTACKER_IP})["data"]
        assert prof["identity"] == "verified" and prof["reputation"] == "high"
        assert prof["connection_score"] == 0
        assert request(sock, "blocks")["data"] == []
        assert _connects()
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
        server.kill()
        server.wait()
    records = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
    assert not [r for r in records if r.get("event") == "block"], out + err


def test_enforce_blocks_recon_over_verified_connections_and_unblock_restores(
    lab: dict[str, str], tmp_path: Path
) -> None:
    """Phase 9 end to end: Nikto-style requests inside real TCP connections
    (evidence bound to the handshake) -> XDP drop -> unblock -> reachable again."""
    from pwdog.control import request

    server = subprocess.Popen(["ip", "netns", "exec", NS_S, sys.executable, "-c",
                               HTTP_LISTENER])  # fmt: skip
    sensor, sock = _enforce_sensor(tmp_path)
    try:
        time.sleep(0.3)
        sent = [_http_get(path) for path in RECON]
        assert sent[0]
        time.sleep(1.0)
        (blk,) = request(sock, "blocks")["data"]
        assert blk["ip"] == ATTACKER_IP and blk["ttl"] == 30 and blk["by"] == "auto"
        assert not _connects(1.0)  # XDP drops its SYN now
        assert request(sock, "status")["data"]["loader_stats"] is not None
        rec = request(sock, "unblock", {"ip": ATTACKER_IP})["data"]
        assert rec["was_blocked"] is True
        time.sleep(0.3)
        assert _http_get("/")  # rollback works
        assert request(sock, "blocks")["data"] == []
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
        server.kill()
        server.wait()
    records = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
    (block,) = [r for r in records if r.get("event") == "block"]
    assert block["rule"] == "verified_high_risk" and block["identity"] == "verified", out + err
    assert block["connection_score"] >= 70 and block["src"] == ATTACKER_IP
    assert block["connection_evidence"].get("http_recon_path", 0) >= 1
    # The bound path used to print blocks without a wall time (journal only).
    assert all(isinstance(r.get("wall"), float) for r in records), out
    assert abs(block["expires"] - (block["wall"] + block["ttl"])) < 0.01
    assert any(r.get("event") == "unblock" for r in records)
    logged = (tmp_path / "logs" / "blocked_ips.log").read_text()
    assert '"event":"block"' in logged and '"event":"unblock"' in logged


def test_enforce_never_blocks_spoofable_or_allowlisted_sources(
    lab: dict[str, str], tmp_path: Path
) -> None:
    from pwdog.control import request

    # 1. Crafted probes only, no handshake: high risk but unverified -> no block.
    sensor, sock = _enforce_sensor(tmp_path / "a")
    try:
        _attack(lab)
        time.sleep(1.0)
        prof = request(sock, "profile", {"ip": ATTACKER_IP})["data"]
        assert prof["reputation"] == "high" and prof["identity"] == "unverified"
        assert request(sock, "blocks")["data"] == []
    finally:
        sensor.terminate()
        sensor.communicate(timeout=10)
    # 2. Allowlisted: verified and high risk, still never blocked, not even by hand.
    server = subprocess.Popen(["ip", "netns", "exec", NS_S, sys.executable, "-c", LISTENER])
    sensor, sock = _enforce_sensor(tmp_path / "b", allow=[f"{ATTACKER_IP}/32"])
    try:
        time.sleep(0.3)
        assert _connects()
        _attack(lab)
        time.sleep(1.0)
        assert request(sock, "blocks")["data"] == []
        refused = request(sock, "block", {"ip": ATTACKER_IP})
        assert refused["ok"] is False and "allowlisted" in refused["error"]
        assert _connects()
    finally:
        sensor.terminate()
        sensor.communicate(timeout=10)
        server.kill()
        server.wait()


# ------------------------------------------------- Phase 10: the service's privilege model

NOBODY = 65534
CAPS = "bpf,net_admin,perfmon"


def _caps_of(pid: int) -> dict[str, int]:
    out = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in ("CapInh", "CapPrm", "CapEff", "CapAmb", "NoNewPrivs"):
            out[name] = int(value.strip(), 16) if name != "NoNewPrivs" else int(value)
    return out


def _service_like(base: Path, ambient: bool, no_inet: bool = False) -> tuple[Any, Path]:
    """Start the sensor the way systemd/pwdog.service does: an unprivileged
    uid, NoNewPrivileges, bounding set of three, and (if `ambient`) those
    three as ambient capabilities. The loader is a root-owned copy with the
    same file capabilities `make install-service` gives it. With `no_inet`,
    the sensor also can't create IP sockets, like the unit's
    RestrictAddressFamilies (ADR-0023)."""
    base.chmod(0o755)
    libexec = base / "libexec"
    libexec.mkdir(mode=0o755)
    loader = libexec / "pwdog-loader"
    shutil.copy(LOADER, loader)
    os.chown(loader, 0, NOBODY)
    loader.chmod(0o750)
    sh("setcap", "cap_bpf,cap_net_admin,cap_perfmon=ep", str(loader))
    state = base / "state"
    state.mkdir(mode=0o750)
    os.chown(state, NOBODY, NOBODY)
    cfg = base / "config.json"
    sock = str(state / "run" / "pwdog.sock")
    cfg.write_text(json.dumps({"version": 1, "interface": "vs0",
                               "logging": {"dir": str(state / "logs")},
                               "control": {"socket": sock}}))  # fmt: skip
    cfg.chmod(0o644)
    caps = ["--inh-caps", f"-all,+{CAPS.replace(',', ',+')}"]
    if ambient:
        caps += ["--ambient-caps", f"-all,+{CAPS.replace(',', ',+')}"]
    sensor = subprocess.Popen(
        ["ip", "netns", "exec", NS_S, "setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}",
         "--clear-groups", *caps, "--bounding-set", f"-all,+{CAPS.replace(',', ',+')}",
         "--no-new-privs",
         *([sys.executable, str(ROOT / "tests" / "no_inet.py"), "--"] if no_inet else []),
         sys.executable, "-m", "pwdog.sensor", "--config", str(cfg),
         "--loader", str(loader), "--alerts-only"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=state,
    )  # fmt: skip
    time.sleep(2.0)
    return sensor, state / "run" / "pwdog.sock"


@pytest.fixture
def svc_dir() -> Iterator[Path]:
    """Traversable by the service uid (pytest's tmp_path is under a 0700 dir)."""
    d = Path(tempfile.mkdtemp(prefix="pwdog-svc-", dir="/tmp"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _children(pid: int) -> list[int]:
    kids = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    return [int(k) for k in kids]


def test_service_privilege_model_ends_with_no_capabilities_anywhere(
    lab: dict[str, str], svc_dir: Path
) -> None:
    """ADR-0021 end to end: ambient caps reach the loader under no_new_privs,
    XDP attaches, then the loader AND the sensor hold nothing, and detection
    and the control socket still work."""
    from pwdog.control import request

    sensor, sock = _service_like(svc_dir, ambient=True)
    try:
        assert sensor.poll() is None, sensor.communicate(timeout=5)
        sensor_pid = sensor.pid  # `ip netns exec` and setpriv exec in place
        (loader_pid,) = _children(sensor_pid)
        for pid in (sensor_pid, loader_pid):
            got = _caps_of(pid)
            assert got == {"CapInh": got["CapInh"], "CapPrm": 0, "CapEff": 0, "CapAmb": 0,
                           "NoNewPrivs": 1}, (pid, got)  # fmt: skip
        assert threading_count(sensor_pid) == 2  # main + control thread, started after the drop
        for port in range(3000, 3012):
            send(lab, "0x29", port)
        time.sleep(1.0)
        status = request(sock, "status")["data"]  # root is always admin
        assert status["alerts"] >= 1
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
    records = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
    (started,) = [r for r in records if r.get("event") == "started"]
    assert started["capabilities_dropped"] is True and started["uid"] == NOBODY, err
    assert any(r.get("type") == "xmas_scan" for r in records), out + err


def test_without_ambient_caps_no_new_privs_keeps_the_loader_powerless(
    lab: dict[str, str], svc_dir: Path
) -> None:
    """Why the unit needs AmbientCapabilities: under NoNewPrivileges the
    kernel won't grant the loader's file capabilities, so it can't attach.
    The sensor reports that and exits instead of running blind."""
    sensor, _ = _service_like(svc_dir, ambient=False)
    try:
        code = sensor.wait(timeout=15)
    finally:
        if sensor.poll() is None:
            sensor.kill()
        out, err = sensor.communicate(timeout=10)
    assert code != 0, out
    assert "loader" in err.lower(), err


def test_service_works_without_any_ip_socket(lab: dict[str, str], svc_dir: Path) -> None:
    """ADR-0023: with IP sockets forbidden (the unit's address-family
    filter), the sensor still learns its own address (rtnetlink), the
    loader still attaches XDP, detection and the control socket still work,
    and the sensor reports the sandbox as in force. Before ADR-0023 the
    sensor read its IPv4 address through an AF_INET socket, so under this
    filter `local` came back empty."""
    from pwdog.control import request

    sensor, sock = _service_like(svc_dir, ambient=True, no_inet=True)
    try:
        assert sensor.poll() is None, sensor.communicate(timeout=5)
        for port in range(3100, 3112):
            send(lab, "0x29", port)
        time.sleep(1.0)
        status = request(sock, "status")["data"]
        assert status["alerts"] >= 1
        assert status["ip_sockets_refused"] is True
        assert SENSOR_IP in status["local"]
        # Kernel counters are polled (lab finding: status used to show the
        # previous request's answer). After one poll period they cover the
        # scan: the kernel saw at least every frame the sensor processed.
        time.sleep(STATS_POLL + 1.0)
        status = request(sock, "status")["data"]
        assert status["loader_stats_age"] is not None
        assert status["loader_stats_age"] <= STATS_POLL + 1.0
        assert status["loader_stats"]["packets"] >= status["packets"] >= 12
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
    records = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
    (started,) = [r for r in records if r.get("event") == "started"]
    assert started["ip_sockets_refused"] is True, err
    assert SENSOR_IP in started["local"] and started["capabilities_dropped"] is True


def threading_count(pid: int) -> int:
    return len(list(Path(f"/proc/{pid}/task").iterdir()))


# ------------------------------------------------- Phase 11: false positives

PEER_SERVER = ("import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,"
               "socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',9443));s.listen(16);"
               "c=[s.accept()[0] for _ in range(12)];time.sleep(4);[x.close() for x in c];"
               "time.sleep(2)")  # fmt: skip
HOLDING_CLIENT = (f"import socket,time;c=[socket.create_connection(('{ATTACKER_IP}',9443))"
                  " for _ in range(12)];time.sleep(12)")  # fmt: skip


def test_connections_open_before_start_are_not_scans(lab: dict[str, str], tmp_path: Path) -> None:
    """ADR-0022, the restart case: the sensor host holds 12 connections to a
    peer, the sensor (re)starts, then the peer closes them all. Each FIN+ACK
    is the first packet the new sensor sees on that flow, on 12 distinct
    local ports: a Maimon scan, unless the sensor knew they existed."""
    server = subprocess.Popen(["ip", "netns", "exec", NS_A, sys.executable, "-c", PEER_SERVER])
    time.sleep(0.3)
    client = subprocess.Popen(["ip", "netns", "exec", NS_S, sys.executable, "-c",
                               HOLDING_CLIENT])  # fmt: skip
    time.sleep(0.5)
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "interface": "vs0",
                               "logging": {"dir": str(tmp_path / "logs")},
                               "control": {"enabled": False}}))  # fmt: skip
    cfg.chmod(0o644)
    sensor = subprocess.Popen(
        ["ip", "netns", "exec", NS_S, sys.executable, "-m", "pwdog.sensor", "--config",
         str(cfg), "--loader", str(LOADER), "--alerts-only"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip
    try:
        server.wait(timeout=20)  # it closed all 12 while the sensor watched
        time.sleep(1.0)
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
        client.kill()
        client.wait()
    records = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
    (started,) = [r for r in records if r.get("event") == "started"]
    assert started["existing_connections"] >= 12, out + err
    alerts = [r for r in records if r.get("event") == "alert"]
    assert alerts == [], alerts


# ------------------------------------------------------------- ADR-0024 UDP


def udp_events(events: list[Event]) -> list[UdpEvent]:
    return [e for e in events if isinstance(e, UdpEvent) and e.src == ATTACKER]


def unreach_events(events: list[Event]) -> list[UnreachEvent]:
    return [e for e in events if isinstance(e, UnreachEvent)]


def in_ns(ns: str, code: str, wait: bool = True) -> subprocess.Popen[str] | None:
    """Run a Python snippet inside a namespace with real sockets."""
    argv = ["ip", "netns", "exec", ns, sys.executable, "-c", code]
    if wait:
        sh(*argv)
        return None
    return subprocess.Popen(argv, text=True)


def test_udp_is_reported_once_per_port_per_second(lab: dict[str, str], loader: Loader) -> None:
    assert loader.egress == "tcx"
    frames = [ipv4_packet(ATTACKER_IP, SENSOR_IP, 17, udp_datagram(5353, 7001, b""))] * 3
    frames += [ipv4_packet(ATTACKER_IP, SENSOR_IP, 17, udp_datagram(5353, p, b"hi"))
               for p in (7002, 7003)]  # fmt: skip
    send_frames(lab, *frames)
    got = udp_events(collect(loader))
    assert [(u.dport, u.length, u.sport) for u in got] == [(7001, 0, 5353), (7002, 2, 5353),
                                                           (7003, 2, 5353)]  # fmt: skip
    assert got[0].ttl == 64 and got[0].ip_id == 4343 and str(got[0].dst) == SENSOR_IP


def test_closed_udp_port_is_confirmed_by_our_icmp_reply(
    lab: dict[str, str], loader: Loader
) -> None:
    """The sensor's own kernel answers port unreachable; TCX egress reports it
    with the probe's addresses and ports quoted inside the ICMP error."""
    in_ns(NS_A, "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                "s.bind(('0.0.0.0',41000));"
                f"[s.sendto(b'',('{SENSOR_IP}',p)) for p in (7101,7102,7103)]")  # fmt: skip
    events = collect(loader, 1.5)
    un = unreach_events(events)
    assert [(str(u.src), u.sport, str(u.dst), u.dport) for u in un] == [
        (ATTACKER_IP, 41000, SENSOR_IP, p) for p in (7101, 7102, 7103)
    ]
    assert {u.dport for u in udp_events(events)} == {7101, 7102, 7103}
    s = stats(loader)
    assert s["unreach"] >= 3 and s["udp_events"] >= 3


@pytest.mark.skipif(not HAS_IPV6, reason="kernel built without IPv6")
def test_ipv6_closed_udp_port_is_confirmed(lab: dict[str, str], loader: Loader) -> None:
    sh("ip", "-n", NS_S, "addr", "add", "fd99::10/64", "dev", "vs0", "nodad", check=False)
    sh("ip", "-n", NS_A, "addr", "add", "fd99::20/64", "dev", "va0", "nodad", check=False)
    time.sleep(0.3)
    collect(loader, 0.5)  # drop neighbour discovery noise
    in_ns(NS_A, "import socket;s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);"
                "s.sendto(b'x',('fd99::10',7201))")  # fmt: skip
    events = collect(loader, 1.5)
    un = [u for u in unreach_events(events) if u.src.version == 6]
    assert [(str(u.src), str(u.dst), u.dport) for u in un] == [("fd99::20", "fd99::10", 7201)]
    v6 = [e for e in events if isinstance(e, UdpEvent) and e.src.version == 6]
    assert [(e.dport, e.length) for e in v6] == [(7201, 1)]


def test_replies_to_our_own_datagrams_are_not_probes(lab: dict[str, str], loader: Loader) -> None:
    """Like a resolver: 30 lookups, each from a fresh random port, each
    answered. Then 5 whose socket is gone before the (slow) answer comes back:
    our kernel answers those with port unreachable - to a server we asked,
    not a prober. None of it may be reported."""
    server = in_ns(NS_A, "import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                         "s.bind(('0.0.0.0',9953));s.settimeout(8)\n"
                         "while True:\n"
                         "  d,a=s.recvfrom(64)\n"
                         "  if d==b'late': time.sleep(0.3)\n"
                         "  s.sendto(b'answer',a)", wait=False)  # fmt: skip
    try:
        time.sleep(0.5)
        in_ns(NS_S, "import socket\n"
                    "for i in range(30):\n"
                    "  c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);c.settimeout(2)\n"
                    f"  c.sendto(b'q',('{ATTACKER_IP}',9953));c.recv(64);c.close()\n"
                    "for i in range(5):\n"
                    "  c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                    f"  c.sendto(b'late',('{ATTACKER_IP}',9953));c.close()")  # fmt: skip
        events = collect(loader, 3.0)
    finally:
        assert server is not None
        server.kill()
        server.wait()
    assert udp_events(events) == []
    assert unreach_events(events) == []
    s = stats(loader)
    assert s["udp_replies"] >= 31 and s["egress_udp"] >= 35  # 30 answers + >= 1 late one


def test_sensor_raises_udp_scan_alert_and_never_blocks_it(
    lab: dict[str, str], tmp_path: Path
) -> None:
    """Real datagrams to 20 closed ports, sensor in ENFORCE mode: one udp_scan
    alert with kernel-confirmed closed ports, and no block (ADR-0001: a UDP
    source is never verified)."""
    sensor, sock = _enforce_sensor(tmp_path)
    try:
        in_ns(NS_A, "import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                    "for p in range(8001,8021):\n"
                    f"  s.sendto(b'',('{SENSOR_IP}',p));time.sleep(0.02)")  # fmt: skip
        time.sleep(1.0)
        from pwdog.control import request

        status = request(sock, "status")["data"]
        assert status["egress"] == "tcx" and status["udp_datagrams"] == 20
        # 10 ports, then again at 20 (the count doubled): the Phase 2 rule
        assert status["alert_types"] == {"udp_scan": 2} and status["blocks_active"] == 0
        assert request(sock, "blocks")["data"] == []
    finally:
        sensor.terminate()
        out, err = sensor.communicate(timeout=10)
    records = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
    alerts = [r for r in records if r.get("event") == "alert"]
    assert [a["distinct_ports"] for a in alerts] == [10, 20], out + err
    a = alerts[0]
    assert a["type"] == "udp_scan" and a["src"] == ATTACKER_IP
    assert a["source_verifiable"] is False and a["empty_datagrams"] == 10
    assert a["closed_ports"] >= 1  # on a real host the ICMP rate limit makes it a sample
    assert a["identity"] == "unverified"
    assert not [r for r in records if r.get("event") in ("block", "would_block")]
