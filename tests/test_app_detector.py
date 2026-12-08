"""Application-layer recon: DNS and HTTP parsing, findings, thresholds, bounds."""

import ipaddress
import struct

import pytest

from pwdog.app_detector import (
    AppDetector,
    dns_findings,
    parse_dns_query,
    parse_http_request,
)
from pwdog.config_manager import AppConfig
from pwdog.ingest import PayloadEvent

KALI = ipaddress.ip_address("10.10.10.20")
LOCAL = ipaddress.ip_address("10.10.10.10")


def dns_query(name: str, qtype: int, qclass: int = 1, flags: int = 0x0100) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"
    return struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 0) + q + struct.pack("!HH", qtype,
                                                                                qclass)


def ev(data: bytes, dport: int = 53, proto: int = 17, ts: float = 0.0, src=KALI) -> PayloadEvent:
    return PayloadEvent(ts=ts, src=src, sport=40000, dst=LOCAL, dport=dport, proto=proto,
                        ttl=64, length=len(data), seq=1, data=data)


def http(path: str, ua: str = "Mozilla/5.0", extra: str = "") -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: lab\r\nUser-Agent: {ua}\r\n{extra}\r\n").encode()


# ------------------------------------------------------------------ DNS parse


def test_parse_udp_and_tcp_queries() -> None:
    raw = dns_query("Lab.Local", 252)
    q = parse_dns_query(raw, tcp=False)
    assert (q.name, q.qtype, q.qclass) == ("lab.local", 252, 1)
    tcp = struct.pack("!H", len(raw)) + raw
    assert parse_dns_query(tcp, tcp=True) == q


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\0" * 11,
        dns_query("a.b", 1, flags=0x8180),  # a response
        struct.pack("!HHHHHH", 1, 0, 0, 0, 0, 0) + b"\0\0\x01\0\x01",  # no question
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c\0\x01\0\x01",  # pointer
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x05ab",  # label runs off the end
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + (b"\x3f" + b"a" * 63) * 5 + b"\0\0\1\0\1",
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x02a\n\0\0\1\0\1",  # control byte
    ],
)
def test_malformed_dns_is_ignored(data: bytes) -> None:
    assert parse_dns_query(data, tcp=False) is None


@pytest.mark.parametrize(
    "name,qtype,qclass,kind",
    [
        ("lab.local", 252, 1, "dns_zone_transfer"),
        ("lab.local", 251, 1, "dns_zone_transfer"),
        ("lab.local", 255, 1, "dns_any_query"),
        ("version.bind", 16, 3, "dns_version_probe"),
        ("hostname.bind", 16, 3, "dns_version_probe"),
        ("example.com", 1, 1, None),
        ("example.com", 28, 1, None),
        ("version.bind", 16, 1, None),  # IN class: just an odd name
    ],
)
def test_dns_findings(name: str, qtype: int, qclass: int, kind: str | None) -> None:
    got = dns_findings(parse_dns_query(dns_query(name, qtype, qclass), tcp=False))
    assert [k for k, _ in got] == ([kind] if kind else [])


def test_dns_alert_once_then_cooldown() -> None:
    d = AppDetector(AppConfig(cooldown_seconds=100))
    first = d.observe(ev(dns_query("lab.local", 252)))
    assert [a.type for a in first] == ["dns_zone_transfer"]
    assert first[0].extra["query"] == "lab.local AXFR"
    assert d.observe(ev(dns_query("lab.local", 252), ts=10)) == []  # same query, cooling down
    assert d.observe(ev(dns_query("lab.local", 252), ts=200)) != []


def test_dns_only_on_dns_ports() -> None:
    d = AppDetector(AppConfig())
    assert d.observe(ev(dns_query("lab.local", 252), dport=5353)) == []


# ----------------------------------------------------------------- HTTP parse


def test_parse_http_request() -> None:
    r = parse_http_request(http("/a?b=1", extra="X-Thing: 1\r\n"))
    assert (r.method, r.target, r.version) == ("GET", "/a?b=1", "HTTP/1.1")
    assert r.headers["user-agent"] == "Mozilla/5.0" and r.headers["x-thing"] == "1"


@pytest.mark.parametrize(
    "data",
    [b"", b"\x16\x03\x01\x02\x00", b"get / HTTP/1.1\r\n", b"GET /\r\n", b"GET / FTP/1\r\n",
     b"G / HTTP/1.1\r\n"],
)
def test_non_http_is_ignored(data: bytes) -> None:
    assert parse_http_request(data) is None


def test_truncated_last_header_is_dropped() -> None:
    r = parse_http_request(b"GET / HTTP/1.1\r\nHost: lab\r\nUser-Agent: nik")
    assert "user-agent" not in r.headers and r.headers["host"] == "lab"


def test_header_count_is_bounded() -> None:
    many = "".join(f"H{i}: v\r\n" for i in range(100))
    assert len(parse_http_request(http("/", extra=many)).headers) <= 32


# -------------------------------------------------------------- HTTP findings


@pytest.mark.parametrize(
    "ua,tool",
    [
        ("Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)", "nikto"),
        ("sqlmap/1.8#stable (https://sqlmap.org)", "sqlmap"),
        ("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", "nmap"),
        ("gobuster/3.6", "gobuster"),
        ("Fuzz Faster U Fool v2.1.0-dev", None),  # ffuf hides behind its full name
        ("Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0", None),
        ("curl/8.5.0", None),
    ],
)
def test_scanner_user_agents(ua: str, tool: str | None) -> None:
    d = AppDetector(AppConfig())
    alerts = [a for a in d.observe(ev(http("/", ua), 8080, 6)) if a.type == "http_scanner_ua"]
    assert [a.extra["samples"] for a in alerts] == ([[tool]] if tool else [])


def test_recon_paths_need_threshold_distinct() -> None:
    d = AppDetector(AppConfig(recon_path_threshold=3))
    out = []
    for i, p in enumerate(["/.git/HEAD", "/.git/HEAD", "/.env", "/index.html", "/phpmyadmin/"]):
        out += [a for a in d.observe(ev(http(p), 80, 6, ts=i)) if a.type == "http_recon_path"]
    assert len(out) == 1 and out[0].extra["distinct"] == 3


@pytest.mark.parametrize(
    "path,hit",
    [("/../../etc/passwd", True), ("/%2e%2e/%2e%2e/etc/passwd", True), ("/.git/config", True),
     ("/wp-login.php", True), ("/shell.php", True), ("/shellfish", False),
     ("/github", False), ("/environment", False), ("/about/console-games", False)],
)
def test_recon_path_patterns(path: str, hit: bool) -> None:
    d = AppDetector(AppConfig(recon_path_threshold=1))
    got = any(a.type == "http_recon_path" for a in d.observe(ev(http(path), 80, 6)))
    assert got is hit


def test_path_sweep_counts_distinct_non_static_paths_in_window() -> None:
    d = AppDetector(AppConfig(path_sweep_threshold=40, path_sweep_window=60))
    alerts = []
    for i in range(100):  # 100 assets: never a sweep
        alerts += d.observe(ev(http(f"/static/app{i}.js"), 80, 6, ts=i * 0.1))
    for i in range(39):  # 39 page paths: just below
        alerts += d.observe(ev(http(f"/page{i}"), 80, 6, ts=20 + i * 0.1))
    assert not [a for a in alerts if a.type == "http_path_sweep"]
    alerts = d.observe(ev(http("/page39"), 80, 6, ts=30))
    assert [a.extra["distinct"] for a in alerts if a.type == "http_path_sweep"] == [40]


def test_path_sweep_forgets_outside_window() -> None:
    d = AppDetector(AppConfig(path_sweep_threshold=5, path_sweep_window=60))
    for i in range(4):
        d.observe(ev(http(f"/p{i}"), 80, 6, ts=i * 100.0))  # 100 s apart
    assert not [a for a in d.observe(ev(http("/p9"), 80, 6, ts=500)) if a.type == "http_path_sweep"]


def test_spoof_header_claims_loopback() -> None:
    d = AppDetector(AppConfig())
    hit = d.observe(ev(http("/", extra="X-Forwarded-For: 127.0.0.1\r\n"), 80, 6))
    assert [a.type for a in hit] == ["http_spoof_header"]
    proxy = d.observe(ev(http("/", extra="X-Forwarded-For: 203.0.113.9\r\n"), 80, 6,
                         src=ipaddress.ip_address("10.10.10.30")))
    assert proxy == []


def test_http_only_on_http_ports_and_tcp() -> None:
    d = AppDetector(AppConfig())
    assert d.observe(ev(http("/", "nikto"), 9999, 6)) == []
    assert d.observe(ev(http("/", "nikto"), 80, 17)) == []


def test_attacker_strings_are_clipped_and_printable() -> None:
    d = AppDetector(AppConfig())
    ua = "nikto " + "\x1b[31m" + "A" * 500
    a = [x for x in d.observe(ev(http("/", ua), 80, 6)) if x.type == "http_scanner_ua"][0]
    assert len(a.extra["user_agent"]) <= 120 and "\x1b" not in a.extra["user_agent"]


def test_bounded_sources_and_disabled() -> None:
    d = AppDetector(AppConfig(max_sources=64))
    for n in range(200):
        d.observe(ev(dns_query("x.y", 252), src=ipaddress.ip_address(f"10.1.0.{n}")))
    assert len(d._tracks) == 64
    assert AppDetector(AppConfig(enabled=False)).observe(ev(dns_query("x.y", 252))) == []
