"""Enforcement gate: decide who gets blocked, for how long, and why (Phase 9).

v1 piped every detected source to `portwall block-ip <ip>`: a kernel module
dropped that address forever. Because scan sources are spoofable, a scanner
could make v1 block anyone, including the defender's own gateway and DNS
resolver (ADR-0001). The gate is the one place a block can come from, and it
blocks only when every one of these holds:

  1. mode is `enforce`                (default `alert_only`: it says what it
                                       WOULD block, as `would_block` events)
  2. the CONNECTION score is high       (ADR-0017 weights, but counting only
                                       alerts raised from traffic inside
                                       kernel-verified TCP connections)
  3. identity is verified              (the source completed a TCP handshake:
                                       its address is real, not spoofed)

Rule 2 is the lab's finding. A verified address is not verified evidence:
anyone can forge scans "from" host X, push X's ordinary threat score to
high, and wait for X to connect normally. Counting only alerts whose packets
arrived inside a connection the kernel accepted from X means the evidence
itself came from X. Port scans, fragment tricks and UDP DNS probes are never
connection-bound, so they alert but never block (ADR-0001's accepted miss).
  4. the address is not protected      (allowlist, this host's own addresses,
                                       the default gateway, the DNS servers,
                                       and anything that isn't a unicast host)
  5. the circuit breaker is closed     (more than `max_blocks_per_minute`
                                       automatic blocks pauses automation:
                                       a mass false positive must not take
                                       the network down with it)

Every block expires (ADR-0005). The first block lasts `base_ttl`; each repeat
offence doubles it, up to `max_ttl` (one day, the kernel side's limit). Only
automatic blocks are offences: an operator's manual block is a judgement, not
evidence, so it never escalates a later automatic TTL (ADR-0020 amendment 2).
Every block is logged with its evidence: the rule, the score, how the address
was verified, the alerts behind it. Rollback: `unblock <ip>`, `unblock_all`,
or stop the sensor, which detaches XDP and with it every block (fail open).

This module only decides. Applying is a callback (the loader's `block`
command, ADR-0011), so the policy is testable without a kernel.
"""

from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pwdog.config_manager import EnforcementConfig
from pwdog.flow_table import Addr
from pwdog.profiler import Profile

MAX_OFFENDERS = 65536  # repeat-offence counters kept, LRU
PAUSE_SECONDS = 600.0
RULE = "verified_high_risk"


class BlockRefused(ValueError):
    """A block request the gate will not carry out (protected address, wrong mode...)."""


# --------------------------------------------------------------------------- protected


def default_gateways(route: Path = Path("/proc/net/route")) -> set[Addr]:
    """IPv4 default gateways from the kernel routing table (no privilege needed)."""
    out: set[Addr] = set()
    try:
        lines = route.read_text().splitlines()[1:]
    except OSError:
        return out
    for line in lines:
        f = line.split()
        # Iface Destination Gateway Flags ... ; destination 0 = default route
        if len(f) >= 3 and f[1] == "00000000" and f[2] != "00000000":
            try:
                out.add(ipaddress.IPv4Address(bytes.fromhex(f[2])[::-1]))  # little-endian hex
            except ValueError:
                continue
    return out


RESOLV_FILES = (Path("/etc/resolv.conf"), Path("/run/systemd/resolve/resolv.conf"))


def dns_servers(files: Iterable[Path] = RESOLV_FILES) -> set[Addr]:
    """Nameservers in resolv.conf, including systemd-resolved's real upstreams."""
    out: set[Addr] = set()
    for path in files:
        try:
            text = path.read_text()
        except OSError:
            continue
        for line in text.splitlines():
            f = line.split()
            if len(f) >= 2 and f[0] == "nameserver":
                try:
                    out.add(ipaddress.ip_address(f[1].split("%")[0]))
                except ValueError:
                    continue
    return out


def not_a_host(addr: Addr) -> str | None:
    """Why an address can never be a block target, or None."""
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast:
        return "multicast"
    if isinstance(addr, ipaddress.IPv4Address) and addr == ipaddress.IPv4Address("255.255.255.255"):
        return "broadcast"
    if addr.is_reserved:
        return "reserved range"
    return None


# --------------------------------------------------------------------------- gate


@dataclass
class Block:
    ip: str
    ttl: int
    since: float  # wall clock
    expires: float
    by: str  # "auto" or "uid 1000 pid 123"
    offence: int  # automatic offence number; 0 = manual block (not an offence)


class Gate:
    def __init__(
        self,
        cfg: EnforcementConfig,
        mode: Callable[[], str],
        allowlisted: Callable[[Addr], bool],
        protected: set[Addr],
        apply: Callable[[Addr, int], None],
        remove: Callable[[Addr], None],
        half_life: float,
        high_score: float,
    ) -> None:
        self.cfg = cfg
        self.mode = mode
        self.allowlisted = allowlisted
        self.protected = protected  # this host, gateways, resolvers
        self.apply = apply
        self.remove = remove
        self.half_life = half_life
        self.high_score = high_score
        self.active: OrderedDict[str, Block] = OrderedDict()
        self.offences: OrderedDict[str, int] = OrderedDict()
        self.would: dict[str, float] = {}  # alert_only: last would_block per source
        # Wall time of the last block or unblock per source. An automatic
        # block needs connection-bound evidence NEWER than this (lab finding):
        # otherwise any later alert, even a forged port scan, re-checks a
        # bound score that is still high from old evidence (24 h half-life),
        # and the source is re-blocked at once with a doubled TTL: an operator's
        # unblock is undone, and after expiry a forger can re-block the real
        # host on evidence it already served time for.
        self.last_action: OrderedDict[str, float] = OrderedDict()
        self.recent_auto: list[float] = []
        self.paused_until = 0.0
        self.counters = {"blocks": 0, "would_block": 0, "refused": 0, "unblocks": 0}

    # ---- checks

    def protection(self, addr: Addr) -> str | None:
        """Why `addr` must never be blocked, or None."""
        why = not_a_host(addr)
        if why:
            return why
        if self.allowlisted(addr):
            return "allowlisted"
        if addr in self.protected:
            return "protected (this host, default gateway or DNS server)"
        return None

    def ttl_for(self, ip: str) -> tuple[int, int]:
        """(ttl, offence number) for the next block of `ip`: doubles per repeat."""
        n = self.offences.get(ip, 0) + 1
        return min(self.cfg.max_ttl, self.cfg.base_ttl * 2 ** (n - 1)), n

    def _evidence(self, prof: Profile, now: float) -> dict[str, Any]:
        return {
            "threat_score": round(prof.score_at_time(now, self.half_life), 1),
            "connection_score": round(prof.bound_score_at_time(now, self.half_life), 1),
            "connection_evidence": dict(prof.bound_counts),
            "reputation": prof.reputation,
            "identity": prof.identity,
            "verified_at": prof.verified_at,
            "alerts": prof.alerts,
            "scan_counts": dict(prof.scan_counts),
            "recent": [
                {"wall": s.get("wall"), "type": s.get("type"), "severity": s.get("severity")}
                for s in prof.scans[-5:]
            ],
        }

    # ---- automatic decisions

    def consider(self, prof: Profile, now: float) -> list[dict[str, Any]]:
        """Called after a profile changes (new alert, handshake verified)."""
        ip = prof.ip
        if ip in self.active and self.active[ip].expires > now:
            return []
        if prof.bound_score_at <= self.last_action.get(ip, float("-inf")):
            return []  # no new connection-bound evidence since the last block/unblock
        bound = prof.bound_score_at_time(now, self.half_life)
        if bound < self.high_score or prof.identity != "verified":
            return []  # rules 2 and 3: unforgeable evidence AND a proven address
        addr = ipaddress.ip_address(ip)
        why = self.protection(addr)
        if why is not None:
            return []  # rule 4; the alert itself still says 'allowlisted'
        ttl, offence = self.ttl_for(ip)
        record: dict[str, Any] = {"src": ip, "ttl": ttl, "rule": RULE, "offence": offence,
                                  "by": "auto", **self._evidence(prof, now)}  # fmt: skip
        if self.mode() != "enforce":
            last = self.would.get(ip)
            if last is not None and now - last < ttl:
                return []
            self.would[ip] = now
            if len(self.would) > MAX_OFFENDERS:
                self.would.pop(next(iter(self.would)))
            self.counters["would_block"] += 1
            return [{"event": "would_block", **record, "mode": self.mode()}]
        if now < self.paused_until:
            return []
        self.recent_auto = [t for t in self.recent_auto if now - t < 60.0]
        if len(self.recent_auto) >= self.cfg.max_blocks_per_minute:
            self.paused_until = now + PAUSE_SECONDS
            return [{"event": "enforcement_paused", "until": round(self.paused_until, 3),
                     "reason": f"more than {self.cfg.max_blocks_per_minute} automatic blocks "
                               "in a minute: possible mass false positive",
                     "next": ip}]  # fmt: skip
        try:
            block = self._block(addr, ttl, offence, now, "auto", record)
        except BlockRefused as exc:
            return [{"event": "block_refused", "src": ip, "by": "auto", "reason": str(exc)}]
        self.recent_auto.append(now)
        return [block]

    # ---- operator commands

    def manual_block(self, ip: str, ttl: int | None, who: str, now: float,
                     prof: Profile | None) -> dict[str, Any]:  # fmt: skip
        addr = ipaddress.ip_address(ip)
        ip = str(addr)
        if self.mode() != "enforce":
            raise BlockRefused("sensor is in alert_only mode: set \"mode\": \"enforce\" and reload")
        why = self.protection(addr)
        if why is not None:
            self.counters["refused"] += 1
            raise BlockRefused(f"{ip} is {why}: never blocked")
        # The default TTL is what the next automatic block would get, but a
        # manual block is NOT an offence: offence history must only reflect
        # what the detection rules proved about the source. Otherwise a test
        # block, or an operator acting on a hunch, would silently double the
        # next automatic block, and the evidence chain could no longer say
        # "offence 3" means three rule-backed decisions.
        auto_ttl, next_offence = self.ttl_for(ip)
        ttl = auto_ttl if ttl is None else ttl
        if not 1 <= ttl <= self.cfg.max_ttl:
            raise BlockRefused(f"ttl must be 1..{self.cfg.max_ttl} seconds")
        record: dict[str, Any] = {"src": ip, "ttl": ttl, "rule": "manual", "offence": 0,
                                  "prior_offences": next_offence - 1, "by": who}  # fmt: skip
        if prof is not None:
            record |= self._evidence(prof, now)
        return self._block(addr, ttl, 0, now, who, record)

    def unblock(self, ip: str, who: str, now: float | None = None) -> dict[str, Any]:
        addr = ipaddress.ip_address(ip)
        ip = str(addr)
        block = self.active.pop(ip, None)
        self.remove(addr)  # also clears a block this process doesn't know about
        self._acted(ip, time.time() if now is None else now)
        self.counters["unblocks"] += 1
        return {"event": "unblock", "src": ip, "by": who, "was_blocked": block is not None}

    def unblock_all(self, who: str, now: float | None = None) -> list[dict[str, Any]]:
        return [self.unblock(ip, who, now) for ip in list(self.active)]

    def _acted(self, ip: str, now: float) -> None:
        self.last_action[ip] = now
        self.last_action.move_to_end(ip)
        while len(self.last_action) > MAX_OFFENDERS:
            self.last_action.popitem(last=False)

    def expired(self, ip: str) -> None:
        """The loader removed an expired block from the kernel map."""
        self.active.pop(ip, None)

    def blocks(self, now: float) -> list[dict[str, Any]]:
        return [
            {"ip": b.ip, "ttl": b.ttl, "since": round(b.since, 3), "by": b.by,
             "offence": b.offence, "remaining": max(0, round(b.expires - now))}
            for b in self.active.values() if b.expires > now
        ]  # fmt: skip

    def resume(self) -> None:
        self.paused_until = 0.0
        self.recent_auto.clear()

    # ---- applying

    def _block(self, addr: Addr, ttl: int, offence: int, now: float, who: str,
               record: dict[str, Any]) -> dict[str, Any]:  # fmt: skip
        if len(self.active) >= self.cfg.max_blocks and str(addr) not in self.active:
            self.counters["refused"] += 1
            raise BlockRefused(f"{self.cfg.max_blocks} blocks active: limit reached")
        self.apply(addr, ttl)
        ip = str(addr)
        self.active[ip] = Block(ip, ttl, now, now + ttl, who, offence)
        if offence > 0:  # automatic blocks only; 0 = manual, never escalates
            self.offences[ip] = offence
            self.offences.move_to_end(ip)
            while len(self.offences) > MAX_OFFENDERS:
                self.offences.popitem(last=False)
        self._acted(ip, now)
        self.counters["blocks"] += 1
        return {"event": "block", **record, "expires": round(now + ttl, 3)}

