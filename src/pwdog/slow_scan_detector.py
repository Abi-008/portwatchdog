"""Slow-scan detection: the same evidence as Phase 2, remembered for an hour (Phase 3).

A rate detector has a window. Phase 2 alerts on 10 distinct ports inside 60 s,
so a scanner that sends one probe every 15 s (nmap -T1, "sneaky") or every
5 min (-T0, "paranoid") never has more than 4 ports in any 60-second window
and is never seen. Widening the window to an hour for every packet would cost
an hour of state per source, so this detector keeps a second, cheap ledger:

  per source: {port: last probe time} for at most MAX_PORTS ports, plus the
  times of the last MAX_GAPS probes.

It alerts when one source has probed `port_threshold` distinct ports inside
`window_seconds` (default 8 in 3600 s) without a completed handshake, those
probes span more than the fast detector's window, and the fast detector has
NOT alerted on that source in the same hour. The last two rules are the
definition of a slow scan: one that stayed under the rate detector's radar.
A burst is the fast detector's call; a source it already flagged is not news.

Probes are counted across probe types (a SYN on 21 and a FIN on 22 are two
ports of one survey); INVALID is left to Phase 2, which alerts on one packet.

Timing evidence: a human or a real client produces irregular gaps; a scanner
on a timer produces near-identical ones. The alert reports the mean gap and
its coefficient of variation (stdev / mean); -T1 gives about 15 s and a CV
near 0. It is evidence for the analyst, not a trigger: an attacker can add
jitter for free, so alerting on regularity alone would be easy to dodge.
"""

from __future__ import annotations

import statistics
from collections import OrderedDict, deque
from dataclasses import dataclass, field

from pwdog.config_manager import SlowScanConfig
from pwdog.flow_table import Addr, Flow, Packet
from pwdog.signature_scan_detector import SAMPLE_PORTS, Alert, ProbeType, probe_type

MAX_PORTS = 1024
MAX_GAPS = 64


@dataclass
class _Ledger:
    first_seen: float
    ports: OrderedDict[int, float] = field(default_factory=OrderedDict)  # port -> last probe
    times: deque[float] = field(default_factory=lambda: deque(maxlen=MAX_GAPS))
    types: set[str] = field(default_factory=set)
    ttls: set[int] = field(default_factory=set)
    probes: int = 0
    fast_alert_at: float | None = None
    alerted_at: float | None = None


def gap_stats(times: deque[float] | list[float]) -> tuple[float, float] | None:
    """(mean gap, coefficient of variation) of successive probe times, or None."""
    t = list(times)
    gaps = [b - a for a, b in zip(t, t[1:], strict=False)]
    if len(gaps) < 2:
        return None
    mean = statistics.fmean(gaps)
    if mean <= 0:
        return None
    return mean, statistics.pstdev(gaps) / mean


class SlowScanDetector:
    def __init__(self, config: SlowScanConfig, fast_window: float = 60.0) -> None:
        self.cfg = config
        self.fast_window = fast_window
        self._ledgers: OrderedDict[Addr, _Ledger] = OrderedDict()

    def __len__(self) -> int:
        return len(self._ledgers)

    def observe(self, pkt: Packet, flow: Flow, ts: float, ttl: int = 0) -> Alert | None:
        if not self.cfg.enabled:
            return None
        kind = probe_type(pkt, flow)
        if kind is None or kind is ProbeType.INVALID:
            return None
        led = self._ledgers.pop(pkt.src, None)
        if led is None:
            while len(self._ledgers) >= self.cfg.max_sources:
                self._ledgers.popitem(last=False)  # least recently active source
            led = _Ledger(first_seen=ts)
        self._ledgers[pkt.src] = led

        horizon = ts - self.cfg.window_seconds
        while led.ports and next(iter(led.ports.values())) < horizon:
            led.ports.popitem(last=False)
        led.ports.pop(pkt.dport, None)  # move to the end: ordered by last probe
        if len(led.ports) < MAX_PORTS:
            led.ports[pkt.dport] = ts
        led.times.append(ts)
        led.types.add(kind.value)
        if len(led.ttls) < 16:
            led.ttls.add(ttl)
        led.probes += 1

        n = len(led.ports)
        if n < self.cfg.port_threshold:
            return None
        first = next(iter(led.ports.values()))
        if ts - first < self.fast_window:
            return None  # still inside the rate detector's window: its call, not ours
        if led.fast_alert_at is not None and ts - led.fast_alert_at < self.cfg.window_seconds:
            return None  # the rate detector already caught this source
        # One alert per cooldown (default: per hour), with no early re-alert
        # when the count doubles: a slow scan is one long event, and doubling
        # would let a later fast burst from the same source re-fire it here.
        if led.alerted_at is not None and ts - led.alerted_at < self.cfg.cooldown_seconds:
            return None
        led.alerted_at = ts
        extra: dict[str, object] = {"probe_types": sorted(led.types)}
        stats = gap_stats(led.times)
        if stats is not None:
            extra["mean_gap"] = round(stats[0], 3)
            extra["gap_cv"] = round(stats[1], 3)
        return Alert(
            type="slow_scan",
            src=pkt.src,
            ts=ts,
            distinct_ports=n,
            sample_ports=sorted(led.ports)[:SAMPLE_PORTS],
            probes=led.probes,
            first_seen=first,
            ttl_values=sorted(led.ttls),
            window_values=[],
            reason=(
                f"{n} distinct ports in {round(ts - first)}s without a completed handshake, "
                "never fast enough to trip the rate detector"
            ),
            extra=extra,
        )

    def fast_alerted(self, src: Addr, ts: float) -> None:
        """The signature detector alerted on `src`: its scan is not a slow one."""
        led = self._ledgers.get(src)
        if led is None:
            while len(self._ledgers) >= self.cfg.max_sources:
                self._ledgers.popitem(last=False)
            led = self._ledgers[src] = _Ledger(first_seen=ts)
        led.fast_alert_at = ts

    def handshake_verified(self, src: Addr, dport: int) -> None:
        """A completed handshake: that port was a client's, not a probe."""
        led = self._ledgers.get(src)
        if led is not None:
            led.ports.pop(dport, None)

    def expire(self, now: float) -> None:
        """Forget sources with no probe and no fast alert inside the window."""
        horizon = now - self.cfg.window_seconds
        stale = [
            src
            for src, led in self._ledgers.items()
            if (not led.times or led.times[-1] < horizon)
            and (led.fast_alert_at is None or led.fast_alert_at < horizon)
        ]
        for src in stale:
            del self._ledgers[src]
