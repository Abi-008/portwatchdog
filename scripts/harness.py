#!/usr/bin/env python3
"""PortWatchdog scan harness: run known scans from the attacker, then score the sensor.

Two halves, one file, standard library only (Kali needs nothing installed):

  On Kali (attacker), as root because raw-packet scans need it:
      sudo python3 scripts/harness.py run --target 10.10.10.10 --out notes/harness/run.json

  On pwdog-dev (sensor), with the sensor's log from `make run-log`:
      python3 scripts/harness.py score notes/harness/run.json notes/harness/sensor.jsonl

`run` executes each scenario, records its wall-clock start/end, and writes a
manifest. `score` lines the sensor's alerts up with those time windows and
prints a results table: every scenario must produce exactly its expected
alert types, and the benign one must produce none. Both VMs keep time through
VMware Tools, so a 2-second tolerance covers clock skew.

Scope: aim only at the lab target. The target is checked against the lab
subnet so a typo can't point nmap at the internet.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

LAB_NET = ipaddress.ip_network("10.10.10.0/24")
SKEW = 2.0  # seconds of clock difference tolerated between the VMs
GAP = 3.0  # quiet seconds between scenarios
BENIGN_PORT = 8080
DNS_PORT = 8053  # scripts/dns_listener.py on the target


@dataclass(frozen=True)
class Scenario:
    name: str
    expect: tuple[str, ...]  # alert types that must fire; () = must stay silent
    argv: tuple[str, ...]  # command, with {target} filled in; empty = built-in
    what: str


HERE = Path(__file__).resolve().parent

SCENARIOS = (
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


def benign(target: str) -> None:
    """Twenty complete connections to one open port, like a client using a service."""
    for _ in range(20):
        try:
            with socket.create_connection((target, BENIGN_PORT), timeout=2) as s:
                s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                s.recv(256)
        except OSError as exc:
            print(f"  benign connect failed: {exc} (is `python3 -m http.server "
                  f"{BENIGN_PORT}` running on the target?)", file=sys.stderr)
            return
        time.sleep(0.1)


def spoof(target: str) -> None:
    """One ordinary request that claims to come from the server itself."""
    try:
        with socket.create_connection((target, BENIGN_PORT), timeout=2) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: " + target.encode() +
                      b"\r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n")
            s.recv(256)
    except OSError as exc:
        print(f"  spoof request failed: {exc}", file=sys.stderr)


BUILTIN = {"benign": benign, "spoof": spoof}


def run(target: str, out: Path, only: set[str] | None = None) -> int:
    ip = ipaddress.ip_address(target)
    if ip not in LAB_NET:
        print(f"refusing: {ip} is outside the lab network {LAB_NET}", file=sys.stderr)
        return 2
    chosen = [sc for sc in SCENARIOS if not only or sc.name in only]
    for tool in sorted({sc.argv[0] for sc in chosen if sc.argv}):
        if not shutil.which(tool):
            pkg = {"dig": "dnsutils"}.get(tool, tool)
            print(f"missing {tool}: sudo apt install -y {pkg}", file=sys.stderr)
            return 2
    results = []
    for sc in chosen:
        print(f"[{sc.name}] {sc.what}", flush=True)
        start = time.time()
        if sc.argv:
            argv = [a.replace("{target}", str(ip)).replace("{here}", str(HERE))
                    for a in sc.argv]
            # argv list, no shell; output kept quiet, exit code recorded
            rc = subprocess.run(argv, capture_output=True, text=True, check=False).returncode  # noqa: S603
        else:
            BUILTIN[sc.name](str(ip))
            rc = 0
        end = time.time()
        results.append({"name": sc.name, "expect": list(sc.expect), "start": start,
                        "end": end, "rc": rc, "what": sc.what})
        time.sleep(GAP)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"target": str(ip), "scenarios": results}, indent=2) + "\n")
    print(f"manifest written to {out}")
    return 0


def score(manifest: Path, log: Path) -> int:
    plan = json.loads(manifest.read_text())
    alerts = []
    for line in log.read_text().splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("event") == "alert" and "wall" in rec:
            alerts.append(rec)
    rows, failures = [], 0
    for sc in plan["scenarios"]:
        lo, hi = sc["start"] - SKEW, sc["end"] + SKEW
        got = sorted({a["type"] for a in alerts if lo <= a["wall"] <= hi})
        expect = sorted(sc["expect"])
        ok = got == expect
        failures += not ok
        rows.append((sc["name"], ", ".join(expect) or "none",
                     ", ".join(got) or "none", "PASS" if ok else "FAIL"))
    print("| scenario | expected | sensor raised | result |")
    print("|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    print(f"\n{len(rows) - failures}/{len(rows)} scenarios passed")
    return 1 if failures else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the scenarios (on Kali, as root)")
    r.add_argument("--target", default="10.10.10.10")
    r.add_argument("--out", type=Path, default=Path("notes/harness/run.json"))
    r.add_argument("--only", help="comma-separated scenario names (default: all)")
    s = sub.add_parser("score", help="score a sensor log against a run manifest")
    s.add_argument("manifest", type=Path)
    s.add_argument("log", type=Path)
    args = ap.parse_args()
    if args.cmd == "run":
        only = set(args.only.split(",")) if args.only else None
        if only and (unknown := only - {sc.name for sc in SCENARIOS}):
            print(f"unknown scenario(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        return run(args.target, args.out, only)
    return score(args.manifest, args.log)


if __name__ == "__main__":
    sys.exit(main())
