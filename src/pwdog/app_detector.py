"""Application-layer recon detection: DNS and HTTP (Phase 4, ADR-0015).

Port scans find open ports. The next step of reconnaissance asks the
services on them what they know, and two questions give a lot away cheaply.

DNS (RFC 1035). A query is a 12-byte header, then the question: a name
written as length-prefixed labels (3www7example3com0), a 16-bit QTYPE and a
16-bit QCLASS. Over UDP that's the whole datagram; over TCP it's prefixed
with a 2-byte length. Three questions are recon, not resolution:

  AXFR (252) / IXFR (251)   "send me the whole zone": every host name the
                            server is authoritative for, i.e. a map of the
                            network. Only secondary DNS servers have a reason
                            to ask, and they are configured, not anonymous.
  ANY (255)                 "everything you have for this name". Deprecated
                            for resolvers (RFC 8482); used by recon tools and
                            DNS amplification.
  CHAOS-class TXT           version.bind / hostname.bind / id.server: asks the
                            server software for its version, to look up exploits.

HTTP (RFC 9112). A request is a line `METHOD target HTTP/1.1`, header lines
`Name: value`, and a blank line. Recon shows in three places:

  User-Agent        Tools announce themselves (Nikto, sqlmap, Nmap NSE,
                    gobuster...) unless told not to.
  target paths      Requests for files that only exist on misconfigured
                    servers (/.git/, /.env, /phpmyadmin, ../ traversal), and
                    directory brute force: many distinct paths in a minute.
                    A tool can fake its User-Agent; it cannot avoid asking
                    for the paths it is guessing.
  spoof headers     X-Forwarded-For: 127.0.0.1 and friends, sent straight to
                    the server to impersonate a trusted proxy or localhost.

Everything here parses attacker bytes, so the parsers are strict and bounded:
DNS names must be well-formed (no compression pointers in a question, labels
<= 63, name <= 255); HTTP is decoded as latin-1 (never fails), at most 32
headers are read, and every value we keep is truncated. A payload that does
not parse is ignored, never guessed at.

XDP hands up at most the first 512 bytes of the first two data segments of a
flow (ADR-0015), so these detectors work on request prefixes. That is where
the method, path, Host and User-Agent live.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass, field

from pwdog.config_manager import AppConfig
from pwdog.flow_table import Addr
from pwdog.ingest import PayloadEvent
from pwdog.signature_scan_detector import SAMPLE_PORTS, Alert

QTYPE_IXFR, QTYPE_AXFR, QTYPE_ANY = 251, 252, 255
QCLASS_CHAOS = 3
CHAOS_NAMES = {"version.bind", "hostname.bind", "id.server", "version.server", "authors.bind"}
QTYPE_NAMES = {251: "IXFR", 252: "AXFR", 255: "ANY", 16: "TXT"}

MAX_HEADERS = 32
MAX_KEEP = 120  # characters of any attacker string we keep in an alert
SAMPLES = 5
RECON_WINDOW = 600.0  # seconds over which distinct recon paths are counted

# Tool names as they appear in default User-Agents. Matched case-insensitively
# as whole words, so "dirb" does not match "dirbuster" twice or "nikto" inside
# an unrelated word.
SCANNER_UA = re.compile(
    r"\b(nikto|sqlmap|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wfuzz|ffuf|feroxbuster"
    r"|nuclei|acunetix|nessus|openvas|whatweb|wpscan|hydra|jaeles|arachni|w3af|skipfish"
    r"|netsparker|qualys|burp(?:suite)?|zap|zmap|censys(?:inspect)?)\b",
    re.IGNORECASE,
)

# Paths that only a prober asks for. Anchored on path segments.
RECON_PATH = re.compile(
    r"(/\.git(/|$)|/\.svn(/|$)|/\.hg(/|$)|/\.env\b|/\.htaccess|/\.htpasswd|/\.ds_store"
    r"|/\.aws/|/\.ssh/|/wp-login\.php|/wp-admin|/xmlrpc\.php|/phpmyadmin|/pma(/|$)"
    r"|/phpinfo\.php|/server-status|/server-info|/actuator|/cgi-bin/|/manager/html"
    r"|/etc/passwd|/boot\.ini|/win\.ini|/web\.config|/config\.php|/hnap1|/console(/|$)"
    r"|/\.\./|\.\.%2f|%2e%2e|/shell(\.php)?(/|$)|/cmd\.exe)",
    re.IGNORECASE,
)

# Asset requests a browser makes by the dozen: never counted toward a sweep.
STATIC = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|map)$", re.I)

SPOOF_HEADERS = {
    "x-forwarded-for", "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-client-ip",
    "x-real-ip", "true-client-ip", "forwarded", "x-forwarded-host", "x-host",
}  # fmt: skip
LOOPBACK = re.compile(r"(^|[\s,=\"\[])(127\.\d+\.\d+\.\d+|::1|localhost)", re.IGNORECASE)

METHOD = re.compile(r"[A-Z]{3,16}")


# --------------------------------------------------------------------- DNS


@dataclass(frozen=True)
class DnsQuery:
    name: str
    qtype: int
    qclass: int


def parse_dns_query(data: bytes, tcp: bool) -> DnsQuery | None:
    """Parse the first question of a DNS query, or None if `data` isn't one."""
    if tcp:
        if len(data) < 2:
            return None
        data = data[2:]  # RFC 1035 4.2.2: 2-byte length prefix on TCP
    if len(data) < 12 + 5:
        return None
    flags = int.from_bytes(data[2:4])
    qdcount = int.from_bytes(data[4:6])
    if flags & 0x8000 or qdcount < 1:  # QR=1 is a response, not a query
        return None
    labels: list[str] = []
    pos, total = 12, 0
    while True:
        if pos >= len(data):
            return None
        n = data[pos]
        pos += 1
        if n == 0:
            break
        if n > 63:  # compression pointer or reserved bits: not in a question
            return None
        total += n + 1
        if total > 255 or pos + n > len(data):
            return None
        label = data[pos : pos + n]
        if not all(0x21 <= b <= 0x7E for b in label):
            return None  # printable ASCII only: keeps alerts safe to display
        labels.append(label.decode("ascii").lower())
        pos += n
    if pos + 4 > len(data):
        return None
    qtype = int.from_bytes(data[pos : pos + 2])
    qclass = int.from_bytes(data[pos + 2 : pos + 4])
    return DnsQuery(".".join(labels) or ".", qtype, qclass)


def dns_findings(q: DnsQuery) -> list[tuple[str, str]]:
    """(alert type, reason) for a recon query; empty for a normal lookup."""
    if q.qtype in (QTYPE_AXFR, QTYPE_IXFR):
        kind = QTYPE_NAMES[q.qtype]
        return [("dns_zone_transfer", f"{kind} zone transfer request for {q.name}")]
    if q.qtype == QTYPE_ANY:
        return [("dns_any_query", f"ANY query for {q.name} (deprecated, RFC 8482)")]
    if q.qclass == QCLASS_CHAOS and q.name in CHAOS_NAMES:
        return [("dns_version_probe", f"CHAOS query for {q.name}: server fingerprinting")]
    return []


# -------------------------------------------------------------------- HTTP


@dataclass(frozen=True)
class HttpRequest:
    method: str
    target: str
    version: str
    headers: dict[str, str]  # lower-case names, first occurrence wins


def parse_http_request(data: bytes) -> HttpRequest | None:
    """Parse a request line and headers from a (possibly truncated) prefix."""
    text = data.decode("latin-1")
    lines = text.split("\n")
    first = lines[0].rstrip("\r")
    parts = first.split(" ")
    if len(parts) != 3 or not METHOD.fullmatch(parts[0]):
        return None
    method, target, version = parts
    if not version.startswith("HTTP/") or not target or len(target) > 8192:
        return None
    headers: dict[str, str] = {}
    rest = lines[1:]
    if not text.endswith("\n"):
        rest = rest[:-1]  # the last line was cut off mid-way: don't trust half a header
    for raw in rest[:MAX_HEADERS]:
        line = raw.rstrip("\r")
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep or not name or " " in name:
            continue
        headers.setdefault(name.lower(), value.strip()[:512])
    return HttpRequest(method, target, version, headers)


def _clip(s: str) -> str:
    """Keep attacker text short and printable before it goes into an alert."""
    s = "".join(c if " " <= c <= "~" else "?" for c in s)
    return s if len(s) <= MAX_KEEP else s[: MAX_KEEP - 3] + "..."


def _path(target: str) -> str:
    return target.split("?", 1)[0].split("#", 1)[0]


# ---------------------------------------------------------------- detector


@dataclass
class _Track:
    first_seen: float
    items: OrderedDict[str, float] = field(default_factory=OrderedDict)  # item -> first seen
    ports: set[int] = field(default_factory=set)
    ttls: set[int] = field(default_factory=set)
    hits: int = 0
    alerted_at: float | None = None
    alerted_count: int = 0


class AppDetector:
    def __init__(self, config: AppConfig) -> None:
        self.cfg = config
        self._tracks: OrderedDict[tuple[Addr, str], _Track] = OrderedDict()

    def observe(self, ev: PayloadEvent) -> list[Alert]:
        if not self.cfg.enabled or not ev.data:
            return []
        alerts: list[Alert] = []
        if ev.dport in self.cfg.dns_ports:
            q = parse_dns_query(ev.data, tcp=ev.proto == 6)
            if q is not None:
                label = f"{q.name} {QTYPE_NAMES.get(q.qtype, q.qtype)}"
                for kind, reason in dns_findings(q):
                    alerts += self._hit(ev, kind, label, 1, reason, {"query": _clip(label)})
        if ev.proto == 6 and ev.dport in self.cfg.http_ports:
            req = parse_http_request(ev.data)
            if req is not None:
                alerts += self._http(ev, req)
        return alerts

    def _http(self, ev: PayloadEvent, req: HttpRequest) -> list[Alert]:
        out: list[Alert] = []
        ua = req.headers.get("user-agent", "")
        path = _path(req.target)
        base = {"method": _clip(req.method), "path": _clip(path)}
        if ua and (m := SCANNER_UA.search(ua)):
            out += self._hit(
                ev, "http_scanner_ua", m.group(1).lower(), 1,
                f"User-Agent names a scanning tool: {m.group(1)}",
                base | {"user_agent": _clip(ua)},
            )  # fmt: skip
        if RECON_PATH.search(req.target):
            out += self._hit(
                ev, "http_recon_path", path, self.cfg.recon_path_threshold,
                "requests for files only a prober looks for", base, window=RECON_WINDOW,
            )  # fmt: skip
        for name in sorted(SPOOF_HEADERS & req.headers.keys()):
            if LOOPBACK.search(req.headers[name]):
                out += self._hit(
                    ev, "http_spoof_header", name, 1,
                    f"{name} claims the request comes from this host",
                    base | {"header": _clip(f"{name}: {req.headers[name]}")},
                )  # fmt: skip
                break
        if not STATIC.search(path):
            out += self._hit(
                ev, "http_path_sweep", path, self.cfg.path_sweep_threshold,
                f"many distinct paths in {self.cfg.path_sweep_window}s: directory brute force",
                base | {"user_agent": _clip(ua)}, window=self.cfg.path_sweep_window,
            )  # fmt: skip
        return out

    def _hit(
        self,
        ev: PayloadEvent,
        kind: str,
        item: str,
        threshold: int,
        reason: str,
        extra: dict[str, object],
        window: float | None = None,
    ) -> list[Alert]:
        """Count one distinct `item` for (source, kind); alert at `threshold`,
        then again when the count doubles or after the cooldown."""
        key = (ev.src, kind)
        track = self._tracks.pop(key, None)
        if track is None:
            while len(self._tracks) >= self.cfg.max_sources:
                self._tracks.popitem(last=False)
            track = _Track(first_seen=ev.ts)
        self._tracks[key] = track
        if window is not None:
            horizon = ev.ts - window
            while track.items and next(iter(track.items.values())) < horizon:
                track.items.popitem(last=False)
        if item not in track.items and len(track.items) < 4096:
            track.items[item] = ev.ts
        track.hits += 1
        if len(track.ports) < 64:
            track.ports.add(ev.dport)
        if len(track.ttls) < 16:
            track.ttls.add(ev.ttl)
        n = len(track.items)
        if n < threshold:
            return []
        if track.alerted_at is not None:
            cooled = ev.ts - track.alerted_at >= self.cfg.cooldown_seconds
            if not cooled and n < 2 * track.alerted_count:
                return []
        track.alerted_at = ev.ts
        track.alerted_count = n
        samples = [_clip(s) for s in list(track.items)[-SAMPLES:]]
        return [
            Alert(
                type=kind,
                src=ev.src,
                ts=ev.ts,
                distinct_ports=len(track.ports),
                sample_ports=sorted(track.ports)[:SAMPLE_PORTS],
                probes=track.hits,
                first_seen=track.first_seen,
                ttl_values=sorted(track.ttls),
                window_values=[],
                reason=reason,
                extra=extra | {"distinct": n, "samples": samples},
            )
        ]
