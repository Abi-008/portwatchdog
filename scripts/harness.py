#!/usr/bin/env python3
"""PortWatchdog scan harness: run known traffic from the attacker, then score the sensor.

Two halves, one file, standard library only (Kali needs nothing installed):

  On Kali (attacker), as root because raw-packet scans need it:
      sudo python3 scripts/harness.py run --target 10.10.10.10 --out notes/harness/run.json
      sudo python3 scripts/harness.py run --suite matrix,evasion,hping,benign ...

  On pwdog-dev (sensor), benign traffic the sensor host itself starts:
      python3 scripts/harness.py local --out notes/harness/local.json

  Scoring, on pwdog-dev, against the sensor's JSON log (the journal for the
  service: journalctl -u pwdog -o cat --since ... > sensor.jsonl):
      python3 scripts/harness.py score notes/harness/run.json notes/harness/sensor.jsonl

Suites (Phase 11 test matrix; `core` is the Phase 2-9 regression set):

  benign   real clients from Kali's own address: browsing, a 35-page visit,
           health checks, a few ports, DNS lookups, retries. Must stay silent.
  matrix   six TCP scan types x Nmap timing templates T1-T5. Each cell scans
           from its own spoofed lab address, so cells don't share detector
           state (cooldowns, ledgers) and can run side by side.
  evasion  decoys, 16-byte fragments, padding, source port 53, bad
           checksums, scan delays either side of the fast/slow boundary,
           one-under-threshold, and scans v2 does not cover (UDP, SCTP, IP
           protocol), recorded as INFO, not hidden.
  hping    hand-made probes with hping3 (spoofed): flag sets, ECN SYNs,
           same-port repeats, ICMP and UDP (INFO).
  core     the 19 Phase 2-9 scenarios from Kali's own address.
  udp      UDP scans (ADR-0024): nmap -sU at T1-T5, --top-ports, under the
           threshold; and benign UDP from Kali's own address (a few
           services, a DNS burst from random ports, mDNS, broadcasts) that
           must stay silent. With `local --udp-peer`, pwdog-dev itself sends
           lookups that are answered (replies must not count as probes).

Each scenario records its window and its source addresses. `score` takes
the alerts from those sources inside the window: an attack passes when it
raised exactly its expected types; a benign scenario passes when it raised
none. Alerts from addresses no scenario used are reported as stray
(false positives). It also reports how long after the scenario's start the
first expected alert came. Both VMs keep time through VMware Tools, so a
2-second tolerance covers clock skew.

Scope: aim only at the lab. The target and every spoofed source are checked
against the lab subnet so a typo can't point nmap at the internet.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

LAB_NET = ipaddress.ip_network("10.10.10.0/24")
POOL = "10.10.10.100-10.10.10.199"  # spoofed sources: unused lab addresses
SKEW = 2.0  # seconds of clock difference tolerated between the VMs
GAP = 3.0  # quiet seconds between scenarios
BENIGN_PORT = 8080
DNS_PORT = 8053  # scripts/dns_listener.py on the target
SUITES = ("benign", "matrix", "evasion", "hping", "core", "udp")
HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scenario:
    name: str
    expect: tuple[str, ...]  # alert types that must fire; () = must stay silent
    argv: tuple[str, ...]  # command; empty = built-in. {target} {iface} {src} {src1}.. {here}
    what: str
    suite: str = "core"
    spoof: int = 0  # spoofed source addresses this scenario needs from the pool
    info: bool = False  # coverage probe: record what fires, don't pass/fail
    parallel: bool = False  # runs alongside the neighbouring parallel scenarios
    pause: float = GAP  # quiet seconds before and after (detector windows)
    benign: bool = False  # ordinary traffic: counted in the false-positive line


def nmap(flag: str, *extra: str) -> tuple[str, ...]:
    """An nmap scan from a spoofed lab address: no ping, no DNS, no retries."""
    return ("nmap", flag, "-Pn", "-n", "--max-retries", "0", "-S", "{src}", "-e", "{iface}",
            *extra, "{target}")  # fmt: skip


def hping(*args: str) -> tuple[str, ...]:
    return ("hping3", "-a", "{src}", "-I", "{iface}", *args, "{target}")


SCAN_TYPES = (
    ("syn", "-sS", "syn_scan"),
    ("fin", "-sF", "fin_scan"),
    ("null", "-sN", "null_scan"),
    ("xmas", "-sX", "xmas_scan"),
    ("ack", "-sA", "ack_scan"),
    ("maimon", "-sM", "maimon_scan"),
)


def matrix() -> tuple[Scenario, ...]:
    cells = []
    # T1 first and side by side: one probe every 15 s, so each cell takes 3
    # minutes and only the hour-long slow-scan ledger can see it.
    for kind, flag, _ in SCAN_TYPES:
        cells.append(Scenario(
            f"{kind}_T1", ("slow_scan",), nmap(flag, "-T1", "-p", "2001-2012"),
            f"{flag} -T1 (sneaky, 15 s apart), 12 ports", "matrix", spoof=1, parallel=True))
    for timing in ("T2", "T3", "T4", "T5"):
        for kind, flag, alert in SCAN_TYPES:
            cells.append(Scenario(
                f"{kind}_{timing}", (alert,), nmap(flag, f"-{timing}", "-p", "2001-2020"),
                f"{flag} -{timing}, 20 ports", "matrix", spoof=1))
    return tuple(cells)  # fmt: skip


EVASION = (
    # Either side of the fast detector's 10-ports-in-60-s line, in parallel.
    Scenario("delay7", ("slow_scan",), nmap("-sS", "--scan-delay", "7s", "-p", "2001-2010"),
             "SYN scan, one probe every 7 s (under the fast detector's rate)", "evasion",
             spoof=1, parallel=True),
    Scenario("delay5", ("syn_scan",), nmap("-sS", "--scan-delay", "5s", "-p", "2001-2013"),
             "SYN scan, one probe every 5 s (just over the rate)", "evasion",
             spoof=1, parallel=True),
    Scenario("decoys", ("syn_scan",),
             nmap("-sS", "-D", "{src1},{src2},{src3}", "-p", "2001-2020"),
             "SYN scan hidden among 3 decoys: every decoy is reported, none is blockable",
             "evasion", spoof=4),
    Scenario("mtu16", ("syn_scan", "tiny_fragment"), nmap("-sS", "--mtu", "16", "-p", "2001-2020"),
             "SYN scan in 16-byte fragments", "evasion", spoof=1),
    Scenario("padded", ("syn_scan",), nmap("-sS", "--data-length", "60", "-p", "2001-2020"),
             "SYN scan with 60 bytes of padding (defeats size signatures)", "evasion", spoof=1),
    Scenario("srcport53", ("syn_scan",), nmap("-sS", "-g", "53", "-p", "2001-2020"),
             "SYN scan from source port 53 (firewall-rule evasion)", "evasion", spoof=1),
    Scenario("badsum", ("syn_scan",), nmap("-sS", "--badsum", "-p", "2001-2020"),
             "SYN scan with bad TCP checksums (stack drops them; XDP still sees them)",
             "evasion", spoof=1),
    Scenario("under", (), nmap("-sS", "-p", "2001-2009"),
             "SYN scan of 9 ports: one under the threshold, silent by design", "evasion",
             spoof=1),
    Scenario("udp", ("udp_scan",), nmap("-sU", "-p", "2001-2020"),
             "UDP scan, 20 ports (ADR-0024; was a gap until then)", "evasion", spoof=1),
    Scenario("sctp", (), nmap("-sY", "-p", "2001-2020"),
             "SCTP INIT scan: not covered", "evasion", spoof=1, info=True),
    Scenario("ipproto", (), nmap("-sO", "-p", "1-20"),
             "IP protocol scan: not covered", "evasion", spoof=1, info=True),
)

HPING = (
    Scenario("hp_syn", ("syn_scan",), hping("-S", "-p", "++2001", "-c", "20", "-i", "u20000"),
             "20 SYNs to consecutive ports", "hping", spoof=1),
    Scenario("hp_fin", ("fin_scan",), hping("-F", "-p", "++2001", "-c", "20", "-i", "u20000"),
             "20 FINs", "hping", spoof=1),
    Scenario("hp_null", ("null_scan",), hping("-p", "++2001", "-c", "20", "-i", "u20000"),
             "20 flagless segments", "hping", spoof=1),
    Scenario("hp_xmas", ("xmas_scan",),
             hping("-F", "-P", "-U", "-p", "++2001", "-c", "20", "-i", "u20000"),
             "20 FIN+PSH+URG", "hping", spoof=1),
    Scenario("hp_ecn", ("syn_scan",),
             hping("-S", "-X", "-Y", "-p", "++2001", "-c", "20", "-i", "u20000"),
             "20 ECN-setup SYNs (SYN+ECE+CWR): a SYN scan, not invalid flags", "hping",
             spoof=1),
    Scenario("hp_synfin", ("invalid_flags",), hping("-S", "-F", "-p", "80", "-c", "1"),
             "one SYN+FIN", "hping", spoof=1),
    Scenario("hp_repeat", (), hping("-S", "-p", "80", "-c", "5", "-i", "u200000"),
             "5 SYNs to one port (a retrying client): silent", "hping", spoof=1),
    Scenario("hp_icmp", (), hping("-1", "-c", "5"),
             "ICMP echo: host discovery, not covered", "hping", spoof=1, info=True),
    Scenario("hp_udp", ("udp_scan",),
             hping("--udp", "-p", "++2001", "-c", "20", "-i", "u20000"),
             "20 empty UDP datagrams to consecutive ports (ADR-0024)", "hping", spoof=1),
)

BENIGN = (
    Scenario("browse", (), (), "a browser session: 60 requests, pages and assets, 20 s",
             "benign"),
    # The sweep window is 60 s and every benign scenario shares Kali's address,
    # so the page-heavy visit gets a minute to itself: two users, not one
    # 45-page-a-minute reader (that would be a crawler, and is reported).
    Scenario("visit35", (), (), "35 distinct pages in 30 s (under the sweep threshold)",
             "benign", pause=60),
    Scenario("health", (), (), f"300 health-check connections to {BENIGN_PORT} in 30 s",
             "benign"),
    Scenario("ports", (), (), "a user trying 5 services (22, 80, 443, 8053, 8080)", "benign"),
    Scenario("dns", (), (), f"40 ordinary DNS lookups (A/AAAA/MX/TXT/PTR) to {DNS_PORT}",
             "benign"),
    Scenario("retry", (), (), "a client retrying a closed port 5 times", "benign"),
)

CORE = (
    # Phase 3 first: the slow scan must start from a source the fast
    # detector has not flagged yet, or it is (correctly) suppressed.
    Scenario("slow", ("slow_scan",),
             ("nmap", "-sS", "-T1", "-p", "1001-1012", "{target}"),
             "sneaky-timed SYN scan (-T1): 12 ports, one every 15 s, about 3 minutes"),
    Scenario("frag", ("syn_scan", "tiny_fragment"),
             ("nmap", "-sS", "-f", "-p", "501-600", "{target}"),
             "SYN scan hidden in 8-byte fragments (-f), 100 ports"),
    Scenario("overlap", ("fragment_overlap",),
             ("python3", "{here}/frag_probe.py", "--target", "{target}", "--count", "3"),
             "3 datagrams whose fragments overlap (RFC 3128 evasion)"),
    Scenario("syn", ("syn_scan",), ("nmap", "-sS", "-p", "1-100", "{target}"),
             "half-open SYN scan, 100 ports"),
    Scenario("fin", ("fin_scan",), ("nmap", "-sF", "-p", "1-100", "{target}"),
             "FIN scan, 100 ports"),
    Scenario("null", ("null_scan",), ("nmap", "-sN", "-p", "1-100", "{target}"),
             "NULL scan (no flags), 100 ports"),
    Scenario("xmas", ("xmas_scan",), ("nmap", "-sX", "-p", "1-100", "{target}"),
             "Xmas scan (FIN+PSH+URG), 100 ports"),
    Scenario("ack", ("ack_scan",), ("nmap", "-sA", "-p", "1-100", "{target}"),
             "ACK scan (firewall mapping), 100 ports"),
    Scenario("maimon", ("maimon_scan",), ("nmap", "-sM", "-p", "1-100", "{target}"),
             "Maimon scan (FIN+ACK), 100 ports"),
    Scenario("connect", ("syn_scan",), ("nmap", "-sT", "-p", "101-400", "{target}"),
             "full-connect scan, 300 ports (re-alerts: doubled since the SYN scan)"),
    Scenario("invalid", ("invalid_flags",),
             ("hping3", "-c", "1", "-S", "-F", "-p", "80", "{target}"),
             "one SYN+FIN packet: a flag combination no TCP stack sends"),
    # Phase 4: application-layer recon. DNS goes to the lab listener on 8053
    # (scripts/dns_listener.py, run on the target): AXFR and ANY travel over
    # TCP, so a handshake must complete before the query is sent.
    Scenario("dns_axfr", ("dns_zone_transfer",),
             ("dig", "-p", str(DNS_PORT), "+tries=1", "+time=2", "AXFR", "lab.local", "@{target}"),
             "DNS zone transfer attempt (AXFR)"),
    Scenario("dns_any", ("dns_any_query",),
             ("dig", "-p", str(DNS_PORT), "+tries=1", "+time=2", "ANY", "lab.local", "@{target}"),
             "DNS ANY query"),
    Scenario("dns_version", ("dns_version_probe",),
             ("dig", "-p", str(DNS_PORT), "+tries=1", "+time=2", "CH", "TXT", "version.bind",
              "@{target}"),
             "DNS server fingerprint (CHAOS TXT version.bind)"),
    Scenario("dirb", ("http_path_sweep", "http_recon_path"),
             ("dirb", f"http://{{target}}:{BENIGN_PORT}/", "/usr/share/dirb/wordlists/small.txt",
              "-S", "-r"),
             "dirb: 959-word directory brute force, browser-like User-Agent"),
    # Nikto >= 2.5 sends a current Chrome User-Agent by default (2.6.1 on Kali,
    # 2026-12: 6437 of 6560 requests), so it is caught by what it asks for,
    # not by its name. The User-Agent rule is exercised by the nse scenario.
    Scenario("nikto", ("http_path_sweep", "http_recon_path"),
             ("nikto", "-h", f"http://{{target}}:{BENIGN_PORT}", "-maxtime", "30s",
              "-nointeractive"),
             "web vulnerability scanner (Nikto), 30 seconds"),
    Scenario("nse", ("http_scanner_ua",),
             ("nmap", "-Pn", "-sT", "-p", str(BENIGN_PORT), "--script", "http-title",
              "{target}"),
             "Nmap NSE http-title: one request whose User-Agent names Nmap"),
    Scenario("spoof", ("http_spoof_header",), (),
             "one request claiming X-Forwarded-For: 127.0.0.1"),
    Scenario("benign", (), (), f"20 normal connections to port {BENIGN_PORT}: must NOT alert"),
)

UDP = (
    # T1 first, alone: one probe every 15 s, 12 ports, about 3 minutes. Only
    # the hour-long UDP ledger can see it.
    Scenario("udp_T1", ("udp_slow_scan",), nmap("-sU", "-T1", "-p", "2001-2012"),
             "UDP scan -T1 (sneaky, 15 s apart), 12 ports", "udp", spoof=1),
    *(Scenario(f"udp_{t}", ("udp_scan",), nmap("-sU", f"-{t}", "-p", "2001-2020"),
               f"UDP scan -{t}, 20 ports", "udp", spoof=1) for t in ("T2", "T3", "T4", "T5")),
    # nmap sends real protocol payloads to ports it knows (53 gets a
    # version.bind query, which the Phase 4 DNS rules also flag).
    Scenario("udp_top", ("udp_scan", "dns_version_probe"),
             nmap("-sU", "--top-ports", "100"),
             "UDP scan of the 100 most common UDP ports (protocol payloads)", "udp", spoof=1),
    Scenario("udp_under", (), nmap("-sU", "-p", "2001-2009"),
             "UDP scan of 9 ports: one under the threshold, silent by design", "udp", spoof=1),
    Scenario("udp_services", (), (),
             "a user querying 5 UDP services (DNS, NTP, SNMP, syslog, mDNS) once each",
             "udp", benign=True),
    Scenario("udp_dns_burst", (), (),
             f"200 DNS lookups to {DNS_PORT}, each from a new random source port", "udp",
             benign=True),
    Scenario("udp_mdns", (), (), "30 mDNS queries to 224.0.0.251:5353 (multicast)", "udp",
             benign=True),
    Scenario("udp_broadcast", (), (),
             "datagrams to 20 ports of the lab broadcast address (NetBIOS-style chatter)",
             "udp", benign=True),
)

SCENARIOS = BENIGN + matrix() + EVASION + HPING + CORE + UDP

# ----------------------------------------------------------------- built-ins

BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"


def _http(target: str, path: str, headers: str = "") -> None:
    with socket.create_connection((target, BENIGN_PORT), timeout=2) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {BROWSER_UA}\r\n"
                  f"Accept: text/html,*/*\r\n{headers}Connection: close\r\n\r\n".encode())
        s.recv(256)


def _quietly(fn: Callable[..., None], *args: str) -> None:
    try:
        fn(*args)
    except OSError as exc:
        print(f"  request failed: {exc} (is `python3 -m http.server {BENIGN_PORT}` running "
              "on the target?)", file=sys.stderr)


def benign(target: str) -> None:
    """Twenty complete connections to one open port, like a client using a service."""
    for _ in range(20):
        _quietly(_http, target, "/")
        time.sleep(0.1)


def spoof(target: str) -> None:
    """One ordinary request that claims to come from the server itself."""
    _quietly(_http, target, "/", "X-Forwarded-For: 127.0.0.1\r\n")


def browse(target: str) -> None:
    pages = ["/", "/index.html", "/about", "/docs/", "/docs/setup", "/blog/2026/12/xdp",
             "/search?q=xdp", "/contact", "/login", "/docs/faq"]  # fmt: skip
    assets = ["/static/site.css", "/static/app.js", "/img/logo.png", "/favicon.ico",
              "/fonts/inter.woff2"]  # fmt: skip
    for i in range(60):
        path = pages[i % len(pages)] if i % 3 == 0 else assets[i % len(assets)]
        _quietly(_http, target, path)
        time.sleep(0.33)


def visit35(target: str) -> None:
    for i in range(35):
        _quietly(_http, target, f"/articles/{i}/page.html")
        time.sleep(0.85)


def health(target: str) -> None:
    for _ in range(300):
        _quietly(_http, target, "/healthz")
        time.sleep(0.1)


def ports(target: str) -> None:
    for port in (22, 80, 443, DNS_PORT, BENIGN_PORT):
        try:
            socket.create_connection((target, port), timeout=1).close()
        except OSError:
            pass  # closed or filtered: a user would see the error and move on
        time.sleep(1)


def _dns_query(name: str, qtype: int, ident: int) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return ident.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + \
        qtype.to_bytes(2, "big") + b"\x00\x01"


def dns(target: str) -> None:
    kinds = (1, 28, 15, 16, 12)  # A, AAAA, MX, TXT, PTR
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.5)
        for i in range(40):
            s.sendto(_dns_query(f"host{i % 8}.lab.local", kinds[i % 5], i), (target, DNS_PORT))
            try:
                s.recv(512)
            except OSError:
                pass
            time.sleep(0.2)


def retry(target: str) -> None:
    for _ in range(5):
        try:
            socket.create_connection((target, 9), timeout=1).close()
        except OSError:
            pass
        time.sleep(1)


def _udp_send(target: str, port: int, payload: bytes, broadcast: bool = False) -> None:
    """Send one datagram from a new socket (so a new random source port) and
    wait briefly for an answer, like a client."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        if broadcast:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(0.5)
        try:
            s.sendto(payload, (target, port))
            s.recv(512)
        except OSError:
            pass  # closed, filtered or no route: a client would give up and move on


NTP_QUERY = b"\x1b" + 47 * b"\0"  # client mode, version 3
SNMP_GET = bytes.fromhex("302602010104067075626c6963a019020101020100020100"
                         "300e300c06082b060102010101000500")  # v2c get sysDescr, "public"


def udp_services(target: str) -> None:
    """One request to each of five UDP services, like a user checking a box."""
    for port, payload in ((DNS_PORT, _dns_query("host1.lab.local", 1, 7)), (123, NTP_QUERY),
                          (161, SNMP_GET), (514, b"<14>test: hello"),
                          (5353, _dns_query("lab.local", 1, 0))):  # fmt: skip
        _udp_send(target, port, payload)
        time.sleep(1)


def udp_dns_burst(target: str) -> None:
    """What a resolver does: every lookup from a fresh random port."""
    for i in range(200):
        _udp_send(target, DNS_PORT, _dns_query(f"h{i}.lab.local", 1, i))
        time.sleep(0.05)


def udp_mdns(target: str) -> None:
    for i in range(30):
        _udp_send("224.0.0.251", 5353, _dns_query(f"printer{i % 3}.local", 12, 0))
        time.sleep(0.2)


def udp_broadcast(target: str) -> None:
    """Broadcasts reach every host on the subnet, the target included."""
    bcast = str(ipaddress.ip_network(f"{target}/24", strict=False).broadcast_address)
    for port in range(137, 157):
        _udp_send(bcast, port, b"\x00" * 50, broadcast=True)
        time.sleep(0.1)


BUILTIN = {"benign": benign, "spoof": spoof, "browse": browse, "visit35": visit35,
           "health": health, "ports": ports, "dns": dns, "retry": retry,
           "udp_services": udp_services, "udp_dns_burst": udp_dns_burst,
           "udp_mdns": udp_mdns, "udp_broadcast": udp_broadcast}  # fmt: skip

# ----------------------------------------------------------------- run


def own_address(target: str) -> str:
    """The source address the kernel picks to reach the target."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((target, 9))
        return s.getsockname()[0]


def route_iface(target: str) -> str | None:
    try:
        out = subprocess.run(["ip", "-o", "route", "get", target],  # noqa: S603,S607
                             capture_output=True, text=True, check=True).stdout.split()  # fmt: skip
    except (OSError, subprocess.CalledProcessError):
        return None
    return out[out.index("dev") + 1] if "dev" in out else None


def parse_pool(text: str, net: ipaddress.IPv4Network) -> list[str]:
    lo, _, hi = text.partition("-")
    a, b = ipaddress.ip_address(lo), ipaddress.ip_address(hi or lo)
    if a not in net or b not in net or b < a:
        raise ValueError(f"pool {text} must be a range inside the lab network {net}")
    return [str(ipaddress.ip_address(n)) for n in range(int(a), int(b) + 1)]


@dataclass
class Plan:
    target: str
    iface: str | None
    own: str
    pool: list[str]
    results: list[dict] = field(default_factory=list)

    def sources(self, sc: Scenario) -> list[str]:
        if not sc.spoof:
            return [self.own]
        if len(self.pool) < sc.spoof:
            raise RuntimeError("spoof pool exhausted: give a bigger --pool")
        return [self.pool.pop(0) for _ in range(sc.spoof)]


def _argv(sc: Scenario, plan: Plan, srcs: list[str]) -> list[str]:
    subs = {"{target}": plan.target, "{here}": str(HERE), "{iface}": plan.iface or "",
            "{src}": srcs[0]}  # fmt: skip
    subs |= {f"{{src{i}}}": s for i, s in enumerate(srcs) if i}
    out = []
    for a in sc.argv:
        for key, value in subs.items():
            a = a.replace(key, value)
        out.append(a)
    return out


def _ip(*args: str) -> None:
    subprocess.run(["ip", *args], capture_output=True, check=False)  # noqa: S603,S607


def _execute(sc: Scenario, plan: Plan, srcs: list[str]) -> dict:
    start = time.time()
    if sc.argv:
        # nmap can't route from a foreign -S address (7.94: "failed to determine
        # route"), so each spoofed source is briefly a /32 alias on the lab NIC.
        # Replies then come back to us, as they would to a real scanner.
        aliased = srcs if sc.spoof and sc.argv[0] == "nmap" else []
        for src in aliased:
            _ip("addr", "add", f"{src}/32", "dev", plan.iface or "lo")
        try:
            # argv list, no shell; output kept quiet, exit code recorded
            rc = subprocess.run(_argv(sc, plan, srcs), capture_output=True,  # noqa: S603
                                text=True, check=False).returncode  # fmt: skip
        finally:
            for src in aliased:
                _ip("addr", "del", f"{src}/32", "dev", plan.iface or "lo")
    else:
        BUILTIN[sc.name](plan.target)
        rc = 0
    return {"name": sc.name, "suite": sc.suite, "expect": list(sc.expect), "srcs": srcs,
            "info": sc.info, "benign": sc.benign or sc.suite == "benign", "start": start,
            "end": time.time(), "rc": rc, "what": sc.what}


def run(target: str, out: Path, only: set[str] | None = None,
        suites: tuple[str, ...] = ("core",), pool: str = POOL,
        lab_net: ipaddress.IPv4Network = LAB_NET) -> int:  # fmt: skip
    ip = ipaddress.ip_address(target)
    if ip not in lab_net:
        print(f"refusing: {ip} is outside the lab network {lab_net}", file=sys.stderr)
        return 2
    chosen = [sc for sc in SCENARIOS
              if (sc.name in only if only else sc.suite in suites)]  # fmt: skip
    for tool in sorted({sc.argv[0] for sc in chosen if sc.argv}):
        if not shutil.which(tool):
            pkg = {"dig": "dnsutils"}.get(tool, tool)
            print(f"missing {tool}: sudo apt install -y {pkg}", file=sys.stderr)
            return 2
    iface = route_iface(str(ip)) if any(sc.spoof for sc in chosen) else None
    if any(sc.spoof for sc in chosen) and not iface:
        print("can't find the interface that reaches the target (ip route get)", file=sys.stderr)
        return 2
    try:
        addrs = parse_pool(pool, lab_net)
    except ValueError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 2
    plan = Plan(str(ip), iface, own_address(str(ip)), addrs)
    i = 0
    while i < len(chosen):
        group = [chosen[i]]
        while chosen[i].parallel and i + 1 < len(chosen) and chosen[i + 1].parallel:
            i += 1
            group.append(chosen[i])
        i += 1
        pause = max(sc.pause for sc in group)
        if pause > GAP and plan.results:
            time.sleep(pause - GAP)  # the previous scenario already slept GAP
        print(f"[{', '.join(sc.name for sc in group)}] {group[0].what}"
              + (f" (+{len(group) - 1} in parallel)" if len(group) > 1 else ""), flush=True)
        if len(group) == 1:
            plan.results.append(_execute(group[0], plan, plan.sources(group[0])))
        else:
            slots: list[dict] = [{} for _ in group]
            # sources are taken before the threads start: the pool isn't shared
            srcs = [plan.sources(sc) for sc in group]

            def work(k: int, sc: Scenario, slots: list[dict], srcs: list[list[str]]) -> None:
                slots[k] = _execute(sc, plan, srcs[k])

            threads = [threading.Thread(target=work, args=(k, sc, slots, srcs))
                       for k, sc in enumerate(group)]  # fmt: skip
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            plan.results.extend(slots)
        time.sleep(pause)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"target": plan.target, "own": plan.own,
                               "scenarios": plan.results}, indent=2) + "\n")  # fmt: skip
    print(f"manifest written to {out}")
    return 0


# ----------------------------------------------------------------- local benign traffic

LOCAL_SITES = ("https://www.ubuntu.com/", "https://www.debian.org/", "https://www.python.org/",
               "https://pypi.org/", "https://github.com/", "https://www.kernel.org/",
               "https://www.wikipedia.org/", "https://www.mozilla.org/",
               "https://nmap.org/", "https://ebpf.io/")  # fmt: skip


def udp_lookups(peer: str, port: int = DNS_PORT) -> None:
    """Like a resolver talking to `peer`: 60 lookups, each from a new random
    port, each answered; then 10 whose socket is closed before the answer
    arrives (our kernel answers those with port unreachable). Neither the
    answers nor our ICMP may count as a scan by `peer` (ADR-0024)."""
    for i in range(60):
        _udp_send(peer, port, _dns_query(f"svc{i}.lab.local", 1, i))
        time.sleep(0.1)
    for i in range(10):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(_dns_query(f"late{i}.lab.local", 1, i), (peer, port))
        time.sleep(0.2)


def local(out: Path, udp_peer: str | None = None) -> int:
    """Benign traffic the sensor host starts itself (run ON pwdog-dev): replies
    from the internet must never look like scans (ADR-0012)."""
    start = time.time()
    scenarios = []
    if udp_peer is not None:
        if ipaddress.ip_address(udp_peer) not in LAB_NET:
            print(f"refusing: {udp_peer} is outside the lab network {LAB_NET}", file=sys.stderr)
            return 2
        udp_lookups(udp_peer)
        scenarios.append({"name": "local_udp_replies", "suite": "udp", "expect": [],
                          "srcs": [udp_peer], "info": False, "benign": True, "start": start,
                          "end": time.time(), "rc": 0,
                          "what": f"pwdog-dev sends 70 lookups to {udp_peer}:{DNS_PORT} from "
                                  "new ports; 60 answered, 10 answered after the socket closed"})
        start = time.time()  # fmt: skip

    def fetch(url: str) -> None:
        for _ in range(3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": BROWSER_UA})  # noqa: S310
                with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
                    r.read(65536)
            except OSError as exc:
                print(f"  {url}: {exc}", file=sys.stderr)
            time.sleep(1)

    threads = [threading.Thread(target=fetch, args=(u,)) for u in LOCAL_SITES]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for name in ("ubuntu.com", "github.com", "pypi.org", "kernel.org", "debian.org"):
        try:
            socket.getaddrinfo(name, 443)
        except OSError:
            pass
    scenarios.append({"name": "local_web", "suite": "benign", "expect": [], "srcs": ["*"],
                      "info": False, "start": start, "end": time.time(), "rc": 0,
                      "what": "the sensor host browses 10 sites (30 HTTPS fetches) and resolves "
                              "names"})  # fmt: skip
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"target": "local", "scenarios": scenarios}, indent=2) + "\n")
    print(f"manifest written to {out}")
    return 0


# ----------------------------------------------------------------- score


def _alerts(log: Path) -> list[dict]:
    out = []
    for line in log.read_text().splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("event") == "alert" and "wall" in rec:
            out.append(rec)
    return out


def score(manifest: Path | list[Path], log: Path) -> int:
    manifests = manifest if isinstance(manifest, list) else [manifest]
    plan = [sc for m in manifests for sc in json.loads(m.read_text())["scenarios"]]
    alerts = _alerts(log)
    used = {s for sc in plan for s in sc.get("srcs", []) if s != "*"}
    lo_all = min((sc["start"] for sc in plan), default=0) - SKEW
    hi_all = max((sc["end"] for sc in plan), default=0) + SKEW
    rows, failures, attacks, attacks_ok, benign_n, benign_ok = [], 0, 0, 0, 0, 0
    latencies: list[float] = []
    fp_alerts = 0
    for sc in plan:
        lo, hi = sc["start"] - SKEW, sc["end"] + SKEW
        srcs = sc.get("srcs") or ["*"]
        mine = [a for a in alerts if lo <= a["wall"] <= hi
                and ("*" in srcs or a.get("src") in srcs)]  # fmt: skip
        if "*" in srcs:  # local traffic: any source no other scenario used
            mine = [a for a in mine if a.get("src") not in used]
        got = sorted({a["type"] for a in mine})
        expect = sorted(sc["expect"])
        first = [a["wall"] for a in mine if a["type"] in expect]
        latency = f"{max(0.0, min(first) - sc['start']):.1f} s" if first else ""
        if sc.get("info"):
            result = "INFO"
        else:
            ok = got == expect
            if ok and expect and len(srcs) > 1 and "*" not in srcs:
                ok = all(any(a.get("src") == s for a in mine) for s in srcs)  # decoys: everyone
            result = "PASS" if ok else "FAIL"
            failures += not ok
            if expect:
                attacks += 1
                attacks_ok += ok
                if first and ok:
                    latencies.append(min(first) - sc["start"])
            elif sc.get("benign", sc.get("suite") == "benign"):
                benign_n += 1
                benign_ok += ok
                fp_alerts += len(mine)
        src = srcs[0] if len(srcs) == 1 else f"{srcs[0]} +{len(srcs) - 1}"
        rows.append((sc.get("suite", "core"), sc["name"], src, ", ".join(expect) or "none",
                     ", ".join(got) or "none", latency, result))  # fmt: skip
    stray = [a for a in alerts if lo_all <= a["wall"] <= hi_all and a.get("src") not in used
             and not any("*" in (sc.get("srcs") or ["*"]) and sc["start"] - SKEW <= a["wall"]
                         <= sc["end"] + SKEW for sc in plan)]  # fmt: skip
    print("| suite | scenario | source | expected | sensor raised | first alert | result |")
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    print(f"\n{len(rows) - failures - sum(r[6] == 'INFO' for r in rows)}/"
          f"{len(rows) - sum(r[6] == 'INFO' for r in rows)} scenarios passed"
          f" ({sum(r[6] == 'INFO' for r in rows)} INFO not scored)")
    if attacks:
        print(f"detection: {attacks_ok}/{attacks} attack scenarios raised exactly what they should")
    if benign_n:
        print(f"false positives: {benign_n - benign_ok}/{benign_n} benign scenarios alerted "
              f"({fp_alerts} alerts)")
    if latencies:
        print(f"time to first alert: median {statistics.median(latencies):.1f} s, "
              f"max {max(latencies):.1f} s")
    print(f"stray alerts (from addresses no scenario used): {len(stray)}")
    for a in stray[:10]:
        print(f"  {a.get('type')} from {a.get('src')}")
    return 1 if failures or stray else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the scenarios (on Kali, as root)")
    r.add_argument("--target", default="10.10.10.10")
    r.add_argument("--out", type=Path, default=Path("notes/harness/run.json"))
    r.add_argument("--only", help="comma-separated scenario names (overrides --suite)")
    r.add_argument("--suite", default="core", help=f"comma-separated: {','.join(SUITES)} or all")
    r.add_argument("--pool", default=POOL, help="spoofed source range inside the lab network")
    r.add_argument("--lab-net", default=str(LAB_NET), help=argparse.SUPPRESS)
    lo = sub.add_parser("local", help="benign traffic from the sensor host (on pwdog-dev)")
    lo.add_argument("--out", type=Path, default=Path("notes/harness/local.json"))
    lo.add_argument("--udp-peer", help="also send answered UDP lookups to this lab host "
                    "(run scripts/dns_listener.py --addr <it> there first)")
    s = sub.add_parser("score", help="score a sensor log against run manifests")
    s.add_argument("manifest", type=Path, nargs="+", help="manifest(s), then the sensor log")
    args = ap.parse_args()
    if args.cmd == "run":
        only = set(args.only.split(",")) if args.only else None
        if only and (unknown := only - {sc.name for sc in SCENARIOS}):
            print(f"unknown scenario(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        suites = SUITES if args.suite == "all" else tuple(args.suite.split(","))
        if unknown := set(suites) - set(SUITES):
            print(f"unknown suite(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        return run(args.target, args.out, only, suites, args.pool,
                   ipaddress.ip_network(args.lab_net))  # fmt: skip
    if args.cmd == "local":
        return local(args.out, args.udp_peer)
    if len(args.manifest) < 2:
        ap.error("score needs at least one manifest and the sensor log")
    return score(args.manifest[:-1], args.manifest[-1])


if __name__ == "__main__":
    sys.exit(main())
