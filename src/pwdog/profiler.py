"""Attacker profiler: one profile per source address, scored and persisted (Phase 6).

Detectors answer "is this packet stream a scan?". The profiler answers "what do
we know about this source over time?": every alert from a source lands in its
profile, which keeps

  first_seen / last_seen   wall-clock times of its first and newest alert
  scan_counts              alerts per type, e.g. {"syn_scan": 2, "http_recon_path": 1}
  scans                    the newest `history` alerts (type, severity, ports, time)
  threat_score             0-100, decaying (below) -> reputation low / medium / high
  identity                 "verified" once the source completed a TCP handshake
  geo                      offline GeoIP: country, city, ASN, org (global addresses only)
  fingerprint              TTL and TCP window values seen in its probes

Threat score. Each alert adds its severity weight (high 30, medium 15, low 5),
doubled the first time this source shows that alert type: a source that
port-scans, then sweeps web paths, then tries a zone transfer is worse than one
that repeats one scan. The score decays exponentially with a half-life of
`half_life_hours`:

    score(now) = score(t0) * 0.5 ** ((now - t0) / half_life)  +  new weights

so an address that stopped scanning a week ago fades back to low (addresses get
reassigned; a profile must not brand them forever), while one that keeps
scanning stays high. Only the value and its timestamp are stored; the current
score is computed on read. Capped at 100.

The score measures BEHAVIOUR. Whether the address really sent those packets is
a separate field, `identity` (ADR-0001): a SYN scan is spoofable, a completed
handshake is not. Phase 9's enforcement gate needs both, so they stay apart
instead of being folded into one number.

Passive OS hint. A stack starts TTL at 64 (Linux, macOS, BSD), 128 (Windows) or
255 (network gear, Solaris), and each router hop subtracts one, so the smallest
of those at or above the observed TTL estimates the sender's OS and distance.
This replaces v1's "OS fingerprint", which came from ipinfo.io (it has no such
data). It is a hint, not proof: the TTL is attacker-controlled (nmap --ttl).
Raw-packet scanners give themselves away exactly there: a real stack uses one
TTL for every packet, while nmap's raw probes vary it, and nmap's SYN probes use
TCP windows of 1024-4096 where real stacks use 29200-65535.

Safety. Bounded: at most `max_profiles`, and when full the profile with the
lowest current score is evicted (not the oldest: a flood of spoofed sources
must not be able to push a real attacker out). The store is written atomically
(temp file, fsync, rename) 0640 next to the logs, opened with O_NOFOLLOW, and
parsed strictly on load; a damaged file is set aside, never trusted.
"""

from __future__ import annotations

import ipaddress
import json
import os
import stat
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pwdog.config_manager import ProfilerConfig
from pwdog.flow_table import Addr
from pwdog.logger import SEVERITY
from pwdog.signature_scan_detector import Alert

STORE_NAME = "attacker_profiles.json"
STORE_VERSION = 1
MAX_STORE_BYTES = 256 * 1024 * 1024
WEIGHT = {"high": 30.0, "medium": 15.0, "low": 5.0}
NEW_TYPE_FACTOR = 2.0
MAX_SCORE = 100.0
MAX_PORTS = 1024  # distinct target ports remembered per profile
MAX_SAMPLES = 32  # TTL / window values remembered per profile
MAX_VERIFIED_PENDING = 4096
LEVELS = ("low", "medium", "high")
# Hysteresis: a reputation is lowered only once the score has decayed this
# fraction below the threshold that raised it (medium 30 -> demote under 27,
# high 70 -> under 63). Without it a score that lands exactly on a threshold
# (a first slow_scan scores 15 x 2 = 30) is demoted within a second by decay
# and re-raised by the next alert: flapping, one reputation event each way.
DEMOTE_MARGIN = 0.1
INITIAL_TTLS = (32, 64, 128, 255)
OS_BY_TTL = {
    32: "older Windows or embedded device",
    64: "Linux, macOS or BSD",
    128: "Windows",
    255: "network device or Solaris",
}
NMAP_SYN_WINDOWS = frozenset({1024, 2048, 3072, 4096})
MAX_TEXT = 128  # longest string kept from a GeoIP database


# --------------------------------------------------------------------------- fingerprint


def os_hint(ttls: list[int], windows: list[int]) -> dict[str, Any] | None:
    """Passive OS / tool hint from the TTLs and TCP windows a source's probes carried."""
    if not ttls:
        return None
    top = max(ttls)
    initial = next(t for t in INITIAL_TTLS if t >= top)
    hints = []
    if len(set(ttls)) >= 3:
        hints.append("crafted packets: TTL varies per probe (a real stack uses one)")
    if windows and set(windows) <= NMAP_SYN_WINDOWS:
        hints.append("nmap-style raw SYN probes (TCP window 1024-4096)")
    return {
        "initial_ttl": initial,
        "hops": initial - top,
        "os_guess": OS_BY_TTL[initial],
        "confidence": "low" if hints else "medium",
        "tool_hints": hints,
    }


# --------------------------------------------------------------------------- GeoIP


def _text(value: object) -> str | None:
    return value[:MAX_TEXT] if isinstance(value, str) else None


def _name(rec: object, key: str) -> str | None:
    """rec[key]["names"]["en"] from an MMDB record, or None."""
    part = rec.get(key) if isinstance(rec, dict) else None
    names = part.get("names") if isinstance(part, dict) else None
    return _text(names.get("en")) if isinstance(names, dict) else None


def scope(addr: Addr) -> str:
    """Why an address has (or can't have) a location."""
    if addr.is_global:
        return "global"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_private:
        return "private"
    return "reserved"


def _safe_db_file(path: Path) -> str | None:
    """Reason a GeoIP file must not be used, or None. Others must not be able to swap it."""
    try:
        st = os.stat(path)
    except OSError as exc:
        return f"{path}: {exc.strerror}"
    if not stat.S_ISREG(st.st_mode):
        return f"{path} is not a regular file"
    if st.st_mode & 0o002:
        return f"{path} is world-writable"
    if st.st_uid not in (0, os.geteuid()):
        return f"{path} is owned by uid {st.st_uid}, not us or root"
    return None


class GeoIP:
    """Offline lookups in DB-IP Lite (or MaxMind GeoLite2) MMDB files.

    Offline on purpose (ADR-0017): v1 sent every attacker address to ipinfo.io.
    That leaks what we saw to a third party, stalls when the network does, and
    lets a scanner who spoofs thousands of sources burn the API quota. A local
    file costs nothing per lookup, so spoofed sources can't exhaust it.
    """

    def __init__(self, city_db: str = "", asn_db: str = "") -> None:
        self.warnings: list[str] = []
        self.source: str | None = None
        self._city = self._open(city_db)
        self._asn = self._open(asn_db)

    def _open(self, path: str) -> Any:
        if not path:
            return None
        problem = _safe_db_file(Path(path))
        if problem is not None:
            self.warnings.append(f"GeoIP database not used: {problem}")
            return None
        try:
            import maxminddb  # imported here so the profiler still runs without it
        except ImportError:
            self.warnings.append("GeoIP disabled: the maxminddb package is not installed")
            return None
        try:
            reader = maxminddb.open_database(path)
        except (OSError, ValueError, maxminddb.InvalidDatabaseError) as exc:
            self.warnings.append(f"GeoIP database not used: {path}: {exc}")
            return None
        meta = reader.metadata()
        built = time.strftime("%Y-%m-%d", time.gmtime(meta.build_epoch))
        # Name every database that answered, not just the last one opened:
        # country/city come from the City file, ASN/org from the ASN file, and
        # an alert's provenance should say both.
        this = f"{meta.database_type} {built}"
        self.source = this if self.source is None else f"{self.source} + {this}"
        return reader

    @property
    def available(self) -> bool:
        return self._city is not None or self._asn is not None

    def lookup(self, addr: Addr) -> dict[str, Any]:
        where = scope(addr)
        result: dict[str, Any] = {"scope": where}
        if where != "global":
            return result  # RFC 1918 and friends have no location: say so, don't guess
        if not self.available:
            result["found"] = False
            return result
        found = False
        try:
            city = self._city.get(str(addr)) if self._city is not None else None
            asn = self._asn.get(str(addr)) if self._asn is not None else None
        except (ValueError, OSError, RuntimeError):  # corrupt database: never stop detection
            city = asn = None
        if isinstance(city, dict):
            country = city.get("country")
            result["country"] = (
                _text(country.get("iso_code")) if isinstance(country, dict) else None
            )
            result["country_name"] = _name(city, "country")
            result["city"] = _name(city, "city")
            subs = city.get("subdivisions")
            first = subs[0] if isinstance(subs, list) and subs else None
            result["region"] = _name({"s": first}, "s")
            found = True
        if isinstance(asn, dict):
            number = asn.get("autonomous_system_number")
            result["asn"] = number if isinstance(number, int) else None
            result["org"] = _text(asn.get("autonomous_system_organization"))
            found = True
        result["found"] = found
        result["source"] = self.source
        return result

    def close(self) -> None:
        for reader in (self._city, self._asn):
            if reader is not None:
                reader.close()


# --------------------------------------------------------------------------- profiles


@dataclass
class Profile:
    ip: str
    first_seen: float
    last_seen: float
    alerts: int = 0
    scan_counts: dict[str, int] = field(default_factory=dict)
    scans: list[dict[str, Any]] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    score: float = 0.0  # value at score_at; decays from there
    score_at: float = 0.0
    peak_score: float = 0.0
    reputation: str = "low"
    identity: str = "unverified"
    verified_at: float | None = None
    allowlisted: bool = False
    geo: dict[str, Any] = field(default_factory=dict)
    ttls: list[int] = field(default_factory=list)
    windows: list[int] = field(default_factory=list)
    # Evidence-bound score (ADR-0020 amendment): only alerts raised from
    # traffic inside kernel-verified TCP connections, which a third party
    # can't forge. This, not `score`, is what the enforcement gate reads.
    bound_score: float = 0.0
    bound_score_at: float = 0.0
    bound_counts: dict[str, int] = field(default_factory=dict)

    def score_at_time(self, now: float, half_life: float) -> float:
        if self.score <= 0.0:
            return 0.0
        return self.score * 0.5 ** (max(0.0, now - self.score_at) / half_life)

    def bound_score_at_time(self, now: float, half_life: float) -> float:
        if self.bound_score <= 0.0:
            return 0.0
        return self.bound_score * 0.5 ** (max(0.0, now - self.bound_score_at) / half_life)

    def as_dict(self, now: float | None = None, half_life: float | None = None) -> dict[str, Any]:
        """Stored form; with now/half_life also the current score and OS hint (for display)."""
        out: dict[str, Any] = {
            "ip": self.ip,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "alerts": self.alerts,
            "scan_counts": dict(self.scan_counts),
            "scans": list(self.scans),
            "ports": list(self.ports),
            "score": round(self.score, 3),
            "score_at": self.score_at,
            "peak_score": round(self.peak_score, 3),
            "reputation": self.reputation,
            "identity": self.identity,
            "verified_at": self.verified_at,
            "allowlisted": self.allowlisted,
            "geo": dict(self.geo),
            "ttls": list(self.ttls),
            "windows": list(self.windows),
            "bound_score": round(self.bound_score, 3),
            "bound_score_at": self.bound_score_at,
            "bound_counts": dict(self.bound_counts),
        }
        if now is not None and half_life is not None:
            out["threat_score"] = round(self.score_at_time(now, half_life), 1)
            out["connection_score"] = round(self.bound_score_at_time(now, half_life), 1)
            out["os_hint"] = os_hint(self.ttls, self.windows)
        return out


class ProfileFormatError(ValueError):
    """A stored profile isn't what this version writes."""


def _num(obj: dict[str, Any], key: str, optional: bool = False) -> float | None:
    v = obj.get(key)
    if v is None and optional:
        return None
    if isinstance(v, bool) or not isinstance(v, int | float) or v != v or v in (
        float("inf"),
        float("-inf"),
    ):
        raise ProfileFormatError(f"{key} is not a number")
    return float(v)


def _ints(obj: dict[str, Any], key: str, hi: int, limit: int) -> list[int]:
    v = obj.get(key)
    if (
        not isinstance(v, list)
        or len(v) > limit
        or not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= hi for x in v)
    ):
        raise ProfileFormatError(f"{key} is not a list of integers")
    return v


def _counts(v: Any) -> dict[str, int]:
    if not isinstance(v, dict) or not all(
        isinstance(k, str) and len(k) <= 64 and isinstance(n, int) and n >= 0
        for k, n in v.items()
    ):
        raise ProfileFormatError("counts are not a {type: count} object")
    return v


def profile_from_dict(obj: Any, history: int) -> Profile:
    """Rebuild one profile from the store, checking every field."""
    if not isinstance(obj, dict):
        raise ProfileFormatError("profile is not an object")
    ip = obj.get("ip")
    try:
        addr = ipaddress.ip_address(ip)  # type: ignore[arg-type]
    except ValueError:
        raise ProfileFormatError(f"bad ip {ip!r}") from None
    counts = obj.get("scan_counts")
    if not isinstance(counts, dict) or not all(
        isinstance(k, str) and len(k) <= 64 and isinstance(v, int) and v >= 0
        for k, v in counts.items()
    ):
        raise ProfileFormatError("scan_counts is not a {type: count} object")
    scans = obj.get("scans")
    if not isinstance(scans, list) or not all(isinstance(s, dict) for s in scans):
        raise ProfileFormatError("scans is not a list of objects")
    rep = obj.get("reputation")
    identity = obj.get("identity")
    geo = obj.get("geo", {})
    if rep not in LEVELS or identity not in ("verified", "unverified"):
        raise ProfileFormatError("bad reputation or identity")
    if not isinstance(geo, dict) or not isinstance(obj.get("allowlisted"), bool):
        raise ProfileFormatError("bad geo or allowlisted")
    alerts = obj.get("alerts")
    if not isinstance(alerts, int) or isinstance(alerts, bool) or alerts < 0:
        raise ProfileFormatError("alerts is not a count")
    return Profile(
        ip=str(addr),
        first_seen=_num(obj, "first_seen") or 0.0,
        last_seen=_num(obj, "last_seen") or 0.0,
        alerts=alerts,
        scan_counts=counts,
        scans=scans[-history:],
        ports=_ints(obj, "ports", 65535, MAX_PORTS),
        score=min(MAX_SCORE, max(0.0, _num(obj, "score") or 0.0)),
        score_at=_num(obj, "score_at") or 0.0,
        peak_score=min(MAX_SCORE, max(0.0, _num(obj, "peak_score") or 0.0)),
        reputation=rep,
        identity=identity,
        verified_at=_num(obj, "verified_at", optional=True),
        allowlisted=obj["allowlisted"],
        geo=geo,
        ttls=_ints(obj, "ttls", 255, MAX_SAMPLES),
        windows=_ints(obj, "windows", 65535, MAX_SAMPLES),
        # Absent in stores written before Phase 9: no bound evidence then.
        bound_score=min(MAX_SCORE, max(0.0, _num(obj, "bound_score", optional=True) or 0.0)),
        bound_score_at=_num(obj, "bound_score_at", optional=True) or 0.0,
        bound_counts=_counts(obj.get("bound_counts", {})),
    )


def _remember(values: list[int], new: list[int], limit: int) -> None:
    for v in new:
        if v not in values and len(values) < limit:
            values.append(v)
    values.sort()


class Profiler:
    """Per-source profiles, fed alerts and handshake verdicts by the sensor."""

    def __init__(self, cfg: ProfilerConfig, store: Path | None, geoip: GeoIP | None = None):
        self.cfg = cfg
        self.store = store
        self.geoip = geoip or GeoIP()
        self.half_life = cfg.half_life_hours * 3600.0
        self.profiles: OrderedDict[str, Profile] = OrderedDict()
        self.dirty = False
        self.evicted = 0
        self.load_skipped = 0
        # Sources that completed a handshake before they had a profile (dirb
        # connects, then gets flagged). Bounded, oldest forgotten first.
        self._verified: OrderedDict[str, float] = OrderedDict()

    # ---- scoring

    def level(self, score: float) -> str:
        if score >= self.cfg.high_score:
            return "high"
        if score >= self.cfg.medium_score:
            return "medium"
        return "low"

    def _change(self, prof: Profile, new: str, score: float, why: str) -> dict[str, Any]:
        old, prof.reputation = prof.reputation, new
        return {
            "event": "reputation",
            "src": prof.ip,
            "from": old,
            "to": new,
            "threat_score": round(score, 1),
            "identity": prof.identity,
            "reason": why,
        }

    def observe(
        self, alert: Alert, wall: float, allowlisted: bool = False
    ) -> tuple[Profile | None, list[dict[str, Any]]]:
        """Fold one alert into its source's profile. Returns (profile, reputation events)."""
        if not self.cfg.enabled:
            return None, []
        ip = str(alert.src)
        prof = self.profiles.get(ip)
        if prof is None:
            self._make_room(wall)
            prof = Profile(ip=ip, first_seen=wall, last_seen=wall, score_at=wall)
            prof.geo = self.geoip.lookup(alert.src)
            seen = self._verified.pop(ip, None)
            if seen is not None:
                prof.identity, prof.verified_at = "verified", seen
            self.profiles[ip] = prof
        else:
            self.profiles.move_to_end(ip)
        severity = SEVERITY.get(alert.type, "medium")
        weight = WEIGHT[severity]
        new_type = alert.type not in prof.scan_counts
        if new_type:
            weight *= NEW_TYPE_FACTOR
        score = min(MAX_SCORE, prof.score_at_time(wall, self.half_life) + weight)
        prof.score, prof.score_at = score, wall
        prof.peak_score = max(prof.peak_score, score)
        prof.last_seen = wall
        prof.alerts += 1
        prof.allowlisted = allowlisted
        prof.scan_counts[alert.type] = prof.scan_counts.get(alert.type, 0) + 1
        prof.scans.append(
            {
                "wall": round(wall, 3),
                "type": alert.type,
                "severity": severity,
                "distinct_ports": alert.distinct_ports,
                "sample_ports": list(alert.sample_ports),
                "probes": alert.probes,
                "weight": weight,
            }
        )
        del prof.scans[: -self.cfg.history]
        _remember(prof.ports, alert.sample_ports, MAX_PORTS)
        _remember(prof.ttls, alert.ttl_values, MAX_SAMPLES)
        _remember(prof.windows, alert.window_values, MAX_SAMPLES)
        self.dirty = True
        events = []
        level = self.level(score)
        if LEVELS.index(level) > LEVELS.index(prof.reputation):
            why = f"{alert.type} ({severity}{', first of its kind' if new_type else ''})"
            events.append(self._change(prof, level, score, why))
        return prof, events

    def observe_bound(self, alert: Alert, wall: float) -> Profile | None:
        """An alert raised only from traffic inside kernel-verified connections.

        Feeds the evidence-bound score the gate reads. The alert itself was
        already shown and counted by observe(); this adds no history.
        """
        if not self.cfg.enabled:
            return None
        prof = self.profiles.get(str(alert.src))
        if prof is None:
            return None
        weight = WEIGHT[SEVERITY.get(alert.type, "medium")]
        if alert.type not in prof.bound_counts:
            weight *= NEW_TYPE_FACTOR
        prof.bound_score = min(MAX_SCORE, prof.bound_score_at_time(wall, self.half_life) + weight)
        prof.bound_score_at = wall
        prof.bound_counts[alert.type] = prof.bound_counts.get(alert.type, 0) + 1
        self.dirty = True
        return prof

    def handshake_verified(self, src: Addr, wall: float) -> Profile | None:
        """The source completed a TCP handshake: its address is real, not spoofed.

        Returns the profile if this just changed it from unverified to verified.
        """
        if not self.cfg.enabled:
            return None
        ip = str(src)
        prof = self.profiles.get(ip)
        if prof is None:
            self._verified[ip] = wall
            self._verified.move_to_end(ip)
            while len(self._verified) > MAX_VERIFIED_PENDING:
                self._verified.popitem(last=False)
        elif prof.identity != "verified":
            prof.identity, prof.verified_at = "verified", wall
            self.dirty = True
            return prof
        return None

    def _threshold(self, level: str) -> float:
        return {"low": 0.0, "medium": self.cfg.medium_score, "high": self.cfg.high_score}[level]

    def decay(self, now: float) -> list[dict[str, Any]]:
        """Lower reputations whose score has decayed clearly below their level.

        `now` is wall-clock time; it is stamped on each event, like the
        alert-driven ones, so every reputation change in the log has a time.
        """
        events = []
        for prof in self.profiles.values():
            score = prof.score_at_time(now, self.half_life)
            if score >= self._threshold(prof.reputation) * (1 - DEMOTE_MARGIN):
                continue  # inside the hysteresis band: keep the level
            level = self.level(score)
            if LEVELS.index(level) < LEVELS.index(prof.reputation):
                change = self._change(prof, level, score, "no new alerts: score decayed")
                events.append(change | {"wall": round(now, 3)})
                self.dirty = True
        return events

    def _make_room(self, now: float) -> None:
        while len(self.profiles) >= self.cfg.max_profiles:
            # Lowest current score goes first; among equals, the longest idle.
            victim = min(
                self.profiles.values(),
                key=lambda p: (p.score_at_time(now, self.half_life), p.last_seen),
            )
            del self.profiles[victim.ip]
            self.evicted += 1

    # ---- persistence

    def load(self) -> str | None:
        """Read the store. Returns a warning to log, or None."""
        if self.store is None:
            return None
        try:
            fd = os.open(self.store, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            return f"profile store not loaded: {self.store}: {exc.strerror}"
        try:
            with os.fdopen(fd, "rb") as fh:
                raw = fh.read(MAX_STORE_BYTES + 1)
            if len(raw) > MAX_STORE_BYTES:
                raise ProfileFormatError("file too large")
            doc = json.loads(raw)
            if not isinstance(doc, dict) or doc.get("version") != STORE_VERSION:
                raise ProfileFormatError("not a version 1 profile store")
            items = doc.get("profiles")
            if not isinstance(items, list):
                raise ProfileFormatError("profiles is not a list")
        except (ValueError, OSError) as exc:  # JSONDecodeError and ProfileFormatError too
            # Keep the evidence for a human, but never trust it.
            aside = self.store.with_name(f"{self.store.name}.corrupt-{int(time.time())}")
            try:
                os.replace(self.store, aside)
            except OSError as move_exc:
                return f"profile store unreadable ({exc}) and not moved aside ({move_exc})"
            return f"profile store unreadable ({exc}); moved to {aside.name}, starting empty"
        for obj in items[-self.cfg.max_profiles :]:
            try:
                prof = profile_from_dict(obj, self.cfg.history)
            except ProfileFormatError:
                self.load_skipped += 1
                continue
            self.profiles[prof.ip] = prof
        if self.load_skipped:
            return f"profile store: skipped {self.load_skipped} malformed profiles"
        return None

    def save(self) -> None:
        """Write every profile atomically: readers see the old file or the new, never half."""
        if self.store is None or not self.dirty:
            return
        doc = {
            "version": STORE_VERSION,
            "saved": round(time.time(), 3),
            "half_life_hours": self.cfg.half_life_hours,
            "levels": {"medium": self.cfg.medium_score, "high": self.cfg.high_score},
            "profiles": [p.as_dict() for p in self.profiles.values()],
        }
        data = json.dumps(doc, separators=(",", ":")).encode()
        tmp = self.store.with_name(f".{self.store.name}.{os.getpid()}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            tmp.unlink()  # left over from a crash of this same pid number
        except FileNotFoundError:
            pass
        fd = os.open(tmp, flags, 0o640)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.store)  # rename is atomic within one directory
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        dfd = os.open(self.store.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)  # make the rename itself durable
        finally:
            os.close(dfd)
        self.dirty = False


def read_store(path: Path) -> dict[str, Any]:
    """Read-only load for the CLI. Raises OSError / ValueError."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(MAX_STORE_BYTES + 1)
    if len(raw) > MAX_STORE_BYTES:
        raise ValueError("file too large")
    doc = json.loads(raw)
    if not isinstance(doc, dict) or doc.get("version") != STORE_VERSION:
        raise ValueError("not a version 1 profile store")
    return doc
