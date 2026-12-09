"""UDP port-scan detection (ADR-0024).

Why UDP is harder than TCP
--------------------------
A TCP probe gives itself away in one packet: a lone SYN, FIN or flagless
segment opens no real conversation. UDP has no handshake and no flags. One
datagram to port 2001 looks exactly like a DNS query or an NTP request, so a
single packet proves nothing. A UDP scan shows only as a PATTERN: one source
touching many different ports of this host in a short time.

  nmap -sU sends one datagram per port and reads the reply:
    open port     -> the service answers (or stays silent)
    closed port   -> our kernel sends ICMP port unreachable (type 3 code 3)
    filtered      -> silence
  Most probes are EMPTY: nmap only sends a payload to ports it knows a
  protocol for (53 DNS, 123 NTP, 161 SNMP...).

Two sources of evidence, both from the kernel
---------------------------------------------
1. Ingress (XDP): one event per new (source, port), at most once a second,
   unless the datagram answers one WE sent from that port (the TCX egress
   program remembers our own datagrams in udp_out). Without that rule every
   reply to a DNS lookup, each sent from a fresh random port, would look like
   a probe of that port.
2. Egress (TCX): every ICMP port unreachable this host sends, with the
   probe's addresses and ports quoted inside it. That is the kernel's own
   statement that the port was probed AND is closed. It is rate-limited by
   the kernel (net.ipv4.icmp_ratelimit, about one a second per destination),
   so it confirms a sample of the ports, not all of them; and it still
   catches probes XDP could not parse as UDP (a fragmented datagram is
   reassembled only after XDP).

The detector counts the union of both per source. Like Phase 2/3:

  udp_scan       >= port_threshold distinct ports inside window_seconds
                 (default 10 in 60 s); re-alerts after the cooldown or when
                 the count has doubled.
  udp_slow_scan  >= slow_port_threshold distinct ports inside
                 slow_window_seconds (default 8 in an hour), spread over more
                 than the fast window, from a source the fast rule did not
                 flag in that hour: nmap -sU -T1 (one probe every 15 s).

Every alert says alert-only: a UDP source address is never proven (no
handshake), so under ADR-0001 nothing here can lead to a block. The
enforcement gate only acts on evidence from kernel-verified TCP connections,
so this holds by construction, not by a flag someone could flip.

Known benign look-alikes, and what handles them: replies to our own
datagrams (udp_out, in the kernel); multicast and broadcast (mDNS, SSDP,
NetBIOS: the sensor counts only datagrams addressed to this host's own
unicast addresses); a traceroute to this host (UDP to 33434+, one port per
probe): reported, but as `udp_traceroute` (low severity) when the ports are
almost all in that range.

Memory is bounded: `max_sources` sources (LRU), at most MAX_PORTS ports each.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from pwdog.config_manager import UdpConfig
from pwdog.flow_table import Addr
from pwdog.signature_scan_detector import SAMPLE_PORTS, Alert

MAX_PORTS = 1024
UDP_SCAN = "udp_scan"
UDP_SLOW_SCAN = "udp_slow_scan"
UDP_TRACEROUTE = "udp_traceroute"
# Classic traceroute: UDP to 33434 + (hop x probes). 33434-33534 covers 30
# hops x 3 probes with room to spare.
TRACEROUTE_PORTS = range(33434, 33535)
TRACEROUTE_SHARE = 0.8


@dataclass
class _Track:
    first_seen: float
    fast: OrderedDict[int, float] = field(default_factory=OrderedDict)  # port -> first seen
    slow: OrderedDict[int, float] = field(default_factory=OrderedDict)  # port -> last seen
    closed: OrderedDict[int, float] = field(default_factory=OrderedDict)  # port -> last ICMP
    ttls: set[int] = field(default_factory=set)
    datagrams: int = 0
    empty: int = 0
    unreachables: int = 0
    last_seen: float = 0.0
    fast_alerted_at: float | None = None
    fast_alerted_ports: int = 0
    slow_alerted_at: float | None = None


def _slide(ports: OrderedDict[int, float], horizon: float) -> None:
    while ports and next(iter(ports.values())) < horizon:
        ports.popitem(last=False)


class UdpScanDetector:
    def __init__(self, config: UdpConfig) -> None:
        self.cfg = config
        self._tracks: OrderedDict[Addr, _Track] = OrderedDict()

    def __len__(self) -> int:
        return len(self._tracks)

    # ------------------------------------------------------------ evidence in
    def datagram(self, src: Addr, dport: int, ts: float, ttl: int, length: int) -> Alert | None:
        """One inbound datagram the kernel reported (not a reply to us)."""
        if not self.cfg.enabled:
            return None
        track = self._track(src, ts)
        track.datagrams += 1
        if length == 0:
            track.empty += 1
        if len(track.ttls) < 16:
            track.ttls.add(ttl)
        return self._port(src, track, dport, ts)

    def unreachable(self, src: Addr, dport: int, ts: float) -> Alert | None:
        """Our kernel answered `src`'s datagram to `dport` with port unreachable."""
        if not self.cfg.enabled:
            return None
        track = self._track(src, ts)
        track.unreachables += 1
        track.closed.pop(dport, None)
        if len(track.closed) < MAX_PORTS:
            track.closed[dport] = ts
        return self._port(src, track, dport, ts)

    def expire(self, now: float) -> None:
        """Forget sources silent for the whole slow window."""
        horizon = now - self.cfg.slow_window_seconds
        for src in [s for s, t in self._tracks.items() if t.last_seen < horizon]:
            del self._tracks[src]

    # ------------------------------------------------------------ internals
    def _track(self, src: Addr, ts: float) -> _Track:
        track = self._tracks.pop(src, None)
        if track is None:
            while len(self._tracks) >= self.cfg.max_sources:
                self._tracks.popitem(last=False)  # least recently active source
            track = _Track(first_seen=ts)
        self._tracks[src] = track
        track.last_seen = ts
        return track

    def _port(self, src: Addr, track: _Track, port: int, ts: float) -> Alert | None:
        _slide(track.fast, ts - self.cfg.window_seconds)
        _slide(track.slow, ts - self.cfg.slow_window_seconds)
        _slide(track.closed, ts - self.cfg.slow_window_seconds)
        if port not in track.fast and len(track.fast) < MAX_PORTS:
            track.fast[port] = ts
        track.slow.pop(port, None)  # move to the end: ordered by last probe
        if len(track.slow) < MAX_PORTS:
            track.slow[port] = ts

        n = len(track.fast)
        if n >= self.cfg.port_threshold:
            return self._fast_alert(src, track, ts, n)
        return self._slow_alert(src, track, ts)

    def _fast_alert(self, src: Addr, track: _Track, ts: float, n: int) -> Alert | None:
        if track.fast_alerted_at is not None:
            cooled = ts - track.fast_alerted_at >= self.cfg.cooldown_seconds
            if not cooled and n < 2 * track.fast_alerted_ports:
                return None
        track.fast_alerted_at = ts
        track.fast_alerted_ports = n
        ports = sorted(track.fast)
        in_range = sum(p in TRACEROUTE_PORTS for p in ports)
        if in_range >= TRACEROUTE_SHARE * n:
            kind = UDP_TRACEROUTE
            reason = (f"{n} UDP ports in the traceroute range 33434-33534 within "
                      f"{self.cfg.window_seconds}s: a traceroute to this host (or a scan "
                      "dressed as one)")  # fmt: skip
        else:
            kind = UDP_SCAN
            reason = (f"{n} distinct UDP ports in {self.cfg.window_seconds}s that were not "
                      "replies to our own traffic")  # fmt: skip
        return self._alert(kind, src, track, ts, ports, track.fast, reason)

    def _slow_alert(self, src: Addr, track: _Track, ts: float) -> Alert | None:
        n = len(track.slow)
        if n < self.cfg.slow_port_threshold:
            return None
        first = next(iter(track.slow.values()))
        if ts - first < self.cfg.window_seconds:
            return None  # inside the fast window: the fast rule's call, not ours
        if (
            track.fast_alerted_at is not None
            and ts - track.fast_alerted_at < self.cfg.slow_window_seconds
        ):
            return None  # the fast rule already caught this source
        if (
            track.slow_alerted_at is not None
            and ts - track.slow_alerted_at < self.cfg.slow_window_seconds
        ):
            return None  # one alert per slow scan: it is one long event
        track.slow_alerted_at = ts
        reason = (f"{n} distinct UDP ports in {round(ts - first)}s, never fast enough to "
                  "trip the rate rule")  # fmt: skip
        return self._alert(UDP_SLOW_SCAN, src, track, ts, sorted(track.slow), track.slow, reason)

    def _alert(
        self,
        kind: str,
        src: Addr,
        track: _Track,
        ts: float,
        ports: list[int],
        ledger: OrderedDict[int, float],
        reason: str,
    ) -> Alert:
        closed = sorted(p for p in track.closed if p in ledger)
        return Alert(
            type=kind,
            src=src,
            ts=ts,
            distinct_ports=len(ports),
            sample_ports=ports[:SAMPLE_PORTS],
            probes=track.datagrams,
            first_seen=min(ledger.values()) if ledger else track.first_seen,
            ttl_values=sorted(track.ttls),
            window_values=[],
            reason=reason,
            extra={
                "protocol": "udp",
                # Ports our kernel confirmed closed (ICMP port unreachable).
                "closed_ports": len(closed),
                "closed_sample": closed[:SAMPLE_PORTS],
                "empty_datagrams": track.empty,
                # No handshake: the source address is unproven (ADR-0001).
                "source_verifiable": False,
            },
        )
