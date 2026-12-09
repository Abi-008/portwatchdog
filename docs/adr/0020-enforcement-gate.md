# ADR-0020: One gate decides every block: verified high-risk sources only, protected addresses never, every block expiring, logged and revocable

- Status: accepted (2026-12-09)
- Replaces in v1: `portwall.c` (kernel module, `/dev/portwall` rule strings, Netfilter pre-routing hook) and auto-block of every detected source
- Implements: ADR-0001 (verification-gated), ADR-0002 (XDP instead of a module), ADR-0005 (expiry and evidence)

## Context

The XDP program has carried a blocklist since Phase 1: a hash map of
source address → expiry, checked before anything else, written only by the
capability-dropping loader (ADR-0011), swept for expired entries. What was
missing is the policy: who goes into that map, for how long, and how an
operator sees and undoes it. v1's answer was "every detected source, as root,
forever", which let a spoofed scan block the defender's own gateway.

## Decision

`src/pwdog/gate.py` is the only code that asks for a block. An **automatic**
block needs all of:

1. `mode` is `enforce`. The default `alert_only` logs a `would_block` with
   the same evidence instead, once per source per TTL: a dry run an operator
   can review before switching on.
2. **High reputation** (ADR-0017 score ≥ `profiler.high_score`).
3. **Verified identity**: the source completed a TCP handshake that the
   kernel saw (ADR-0009). Pre-handshake probes are spoofable, so a source
   seen only through them is never blocked, however bad it looks. The check
   runs on every alert and again when a high-risk source first completes a
   handshake.
4. **Not protected**: allowlist; this host's own addresses; the default
   gateway (`/proc/net/route`) and DNS servers (`resolv.conf`, including
   systemd-resolved's upstreams) unless `protect_gateway_and_dns` is off;
   anything that is not a unicast host (unspecified, loopback, multicast,
   broadcast, reserved). Protection also binds manual blocks.
5. **Circuit breaker closed**: more than `max_blocks_per_minute` (20)
   automatic blocks pauses automation for 10 minutes and logs
   `enforcement_paused`. A mass false positive (a bad rule, a bad feed)
   should degrade to alert-only, not cut the host off. `ctl resume` re-arms.

**TTL**: `base_ttl` (600 s) for a first offence, doubled per repeat, capped
at `max_ttl` (86400, the loader's limit). The kernel ignores an entry the
instant it expires (fail open); the loader deletes it and reports
`loader_expired` with the drop count.

**Evidence** on every `block`: rule, threat score, reputation, identity and
when it was verified, alert counts by type, the last five alerts, offence
number, TTL and expiry, and who (`auto` or `uid N pid M`). Written to
`blocked_ips.log` and the hash-chained database (ADR-0016).

**Operator control** over the Phase 8 socket (admin only): `block <ip>
[ttl]`, `unblock <ip>`, `unblock_all`, `resume`; `blocks` for anyone with
read access. Refused requests are logged as `block_refused`.

**Rollback** in four steps, fastest first: the TTL; `unblock`;
`unblock_all`; stopping the sensor, which closes the loader, which detaches
XDP and with it every block. The `enforcement` settings reload live; a
switch back to `alert_only` stops new blocks while existing ones run out
(or `unblock_all`).

The gate never blocks ports, only sources: port-level policy belongs to the
host firewall, and a scan detector has no business closing services.

## Consequences

- A spoofed scan, however aggressive, ends in alerts, never in a block of
  the address it forged. A scanner that never completes a handshake is
  detected but not blocked (accepted trade-off, ADR-0001).
- No kernel module, no `CAP_SYS_MODULE`, no rule-string parser in the
  kernel; the drop happens in the XDP fast path before the network stack.
- Blocks do not survive a sensor restart (fail open by design); offence
  history is in memory and resets too.
