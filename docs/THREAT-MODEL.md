# PortWatchdog v2 threat model

What PortWatchdog protects, who it defends against, how each part could be
attacked, and what stops it. Each mitigation links to the ADR that decided
it. Residual risks are listed as such, not hidden.

## What we protect

| Asset | Why it matters |
|---|---|
| The host's availability to legitimate peers | A detector that blocks is a denial-of-service tool if it can be steered. v1 could be made to block its own gateway |
| The host itself | The sensor parses attacker-controlled bytes and holds kernel privileges at start-up |
| The evidence | Logs and block records are how an operator decides whether a block was right |
| The operator's attention | An alert flood hides the alert that matters |

## Who we defend against

| Adversary | Can | Can't |
|---|---|---|
| Remote scanner | Send any packet with any source address, flags, fragments, TTL, payload; scan at any speed; reuse source ports | Complete a TCP handshake from an address whose replies it doesn't receive |
| Remote framer | Forge traffic "from" a victim address to get the victim blocked | Make the kernel report a handshake for the victim |
| Local unprivileged user | Run programs, connect to sockets they're permitted to, read world-readable files | Read 0640/0750 files of `pwdog`, signal the service, write `/etc/portwatchdog` |
| Compromised sensor process | Whatever the `pwdog` user can do after start-up | Use any capability (none are held), gain one (no_new_privs), write outside its 3 directories |

Out of scope: an attacker who already has root on the host, and physical
access.

## Attack surface and mitigations

### 1. Packet parsing (kernel)

- **Threat:** malformed packets crash or confuse the parser. Examples:
  truncated headers, bogus IHL or data offset, IPv6 extension-header
  chains, overlapping fragments.
- **Mitigation:**
  - The XDP program is checked by the BPF verifier, and every access is
    bounds-checked, or it doesn't load.
  - IPv6 extension headers are walked with a fixed limit.
  - Malformed packets are counted (`malformed`) and passed, not
    reported.

  ADR-0002, ADR-0014.
- **Tested:** kernel tests in network namespaces with a bogus IHL and an
  overlong IPv6 extension chain. Lab: 106k packets across the Phase 10
  and 11 runs, 0 counted malformed, 0 ring-buffer drops.

### 2. Payload parsing (userspace)

- **Threat:** attacker bytes in DNS/HTTP payloads exploit a protocol
  library.
- **Mitigation:**
  - The kernel sends at most 512 bytes of the first 2 segments, and only
    for watched ports.
  - They cross the boundary hex-encoded.
  - The parsers are strict and hand-written, with no protocol library.
  - Header count and length are capped, and attacker strings are clipped
    to 120 characters in alerts.

  ADR-0015.

### 3. Steering enforcement (the central threat)

- **Threat:** forge scans from a victim's address so that the victim gets
  blocked: its gateway, its DNS server, a customer.
- **Mitigations, all required for a block** (ADR-0001, ADR-0020):
  1. Identity is proven only by the kernel's TCP state machine reaching
     ESTABLISHED (tracepoint), never by packets we observed (ADR-0009).
  2. The evidence must be bound to that proof. Only alerts from payloads
     inside kernel-verified connections count toward a block. Port scans
     never do. *Found in lab testing:* the first version accepted
     "verified address + any high-risk alerts", so forged scans plus the
     victim's next normal connection blocked the victim.
  3. A re-block needs new connection-bound evidence since the last block
     or unblock. *Found in lab testing:* a stray late alert re-blocked
     a source 0.7 s after an operator unblocked it, on old evidence.
  4. The allowlist, this host's addresses on the watched interface, the
     default gateway, the DNS resolvers, and addresses that aren't a
     single host (unspecified, loopback, multicast, broadcast, reserved)
     can never be blocked, manually or automatically.
  5. A circuit breaker: after 20 automatic blocks within a minute, the
     next one pauses automatic blocking for 10 minutes (`pwdog resume`
     re-arms it). A mass false positive degrades to alerting.
  6. Blocks expire (TTL 600 s doubling, cap 24 h). Stopping the sensor
     lifts every block (fail open).
- **Residual:** a real attacker who completes handshakes from an address
  it controls, then sends recon requests, is blocked. That is the
  intended outcome. A scanner that never handshakes is never blocked, an
  accepted trade-off.

### 4. Evading detection

| Evasion | Result | Record |
|---|---|---|
| Slow scans (`-T1`, `-T0`, scan delays) | Separate hour-long ledger, 8 ports | ADR-0013 |
| Tiny/overlapping fragments, `--mtu 16` | Fragments reported before kernel reassembly; hidden TCP header rebuilt | ADR-0014 |
| Decoys (`-D`) | Every decoy reported; none blockable (no handshakes) | ADR-0022 |
| Padding, source port 53, bad checksums | Detected; XDP sees packets the stack drops | ADR-0022 |
| Faked User-Agent | Caught by what it asks for: recon paths, sweep rate | ADR-0015 |
| Source-port reuse to hide requests | *Found in lab testing:* the per-flow payload budget outlived the connection. Fixed: a new SYN resets it | ADR-0022 |
| Flushing the sensor's memory by flooding | Tiered flow eviction; sources evicted by least evidence, not LRU | ADR-0008 |
| Restarting the sensor (or waiting for one) | Connections open at start-up seeded from `/proc/net/tcp` | ADR-0022 |
| UDP scans (`nmap -sU`, any timing) | Detected: XDP counts new (source, port) pairs, a TCX egress program drops replies to our own UDP and reports every port unreachable we send. Alert-only: a UDP source is never proven | ADR-0024 |
| Making a resolver look like a scanner (forged UDP "answers") | Only datagrams answering one we really sent from that exact port are filtered; anything else counts against its (claimed) source, which can't be blocked | ADR-0024 |
| SCTP, IP-protocol, ICMP scans | **Not detected**. Listed in the matrix as gaps | ADR-0022 |
| Staying under thresholds (9 ports/min, < 8 ports/hour) | **Not detected**, by design: thresholds are configurable | ADR-0012 |

### 5. Privileges

- **Threat:** a bug in the sensor becomes a kernel-level compromise.
- **Mitigation** (ADR-0010, ADR-0011, ADR-0021):
  - The service runs as `pwdog` with exactly CAP_BPF, CAP_NET_ADMIN and
    CAP_PERFMON, under NoNewPrivileges.
  - The loader attaches and then drops everything. The sensor drops
    everything before starting a thread, and checks the result in /proc.
    It refuses to run otherwise.
  - The sandbox has `ProtectSystem=strict`, a syscall filter,
    W^X, and no network at all: no IP sockets and every IP packet
    dropped (ADR-0023). `systemd-analyze security` scores it
    1.3 (OK; 1.8 before ADR-0023).
  - Code (`/opt/pwdog`) and config (`/etc/portwatchdog`) are root-owned,
    so the service can't change them.
- **Residual:** CAP_NET_ADMIN is broad: routes, firewall rules,
  interfaces. It is held only at start-up: 0.8-0.9 s measured from the
  journal (unit started → `started` event with `capabilities_dropped`). A bug in that
  window, in libbpf or the loader before it drops, is the remaining
  kernel-adjacent risk.

### 6. Operator interfaces

- **Threat:** a local user drives the sensor (unblock an attacker, block a
  victim, reload a malicious config), or injects commands.
- **Mitigation** (ADR-0019):
  - The Unix socket is 0660 in a 0750 directory. Roles come from the
    kernel's SO_PEERCRED uid, which the client can't forge.
  - Commands come from a fixed JSON table and are validated. There is no
    shell and no rule strings.
  - Refusals are logged.
  - The CLI has no privilege of its own.

### 7. Evidence integrity

- **Threat:** someone edits or deletes log rows to hide an attack or to
  justify a block.
- **Mitigation** (ADR-0016):
  - Every row is in a SHA-256 hash chain, and `pwdog logs verify`
    detects an edit or deletion.
  - Files are opened with O_NOFOLLOW, 0640 in a 0750 directory.
  - A logging failure never stops detection.
- **Residual:** truncating the tail of the log is undetectable without an
  off-host copy of the latest hash. Shipping that is future work.

### 8. Alert flooding

- **Threat:** a scan storm buries the important alert, or attacker
  strings inject markup into desktop pop-ups.
- **Mitigation** (ADR-0018):
  - A per-source cooldown with summaries, and a global cap of 6 a minute
    plus a storm notice.
  - Two pop-ups bypass the cap: a source rising to high risk, and a
    block.
  - Pop-up text is built from validated fields only.
  - The notifier runs as the desktop user, read-only.

### 9. Privacy

- **Threat:** v1 sent every attacker address to ipinfo.io. That leaked
  data, and a spoofed flood could burn the API quota.
- **Mitigation** (ADR-0017, ADR-0023): offline DB-IP Lite GeoIP. The
  sensor has no code that opens a network connection, and the kernel
  enforces that. The unit allows only AF_UNIX and AF_NETLINK sockets
  (seccomp on `socket()`), and `IPAddressDeny=any` drops every IP packet
  of the service's cgroup (cgroup BPF). Interface addresses are read over
  rtnetlink. Even a compromised sensor can't send its logs or profiles
  anywhere. `pwdog status` shows "IP sockets refused", and
  `make check-sandbox` proves each layer on its own.

## Residual risks, summarised

1. CAP_NET_ADMIN during start-up (under a second).
2. TCP and UDP only: SCTP, IP-protocol and ICMP reconnaissance are not
   detected. UDP scans are alert-only (ADR-0024).
3. Below-threshold scans are not detected; the thresholds are a tuning
   choice.
4. Log-tail truncation needs an off-host hash anchor.
5. A flow idle for more than 600 s and then closed by its peer looks new.
   Ten such flows from one address within a minute would raise a false
   ACK/Maimon alert. This is rare, documented and not fixed.
6. Blocks don't survive a restart (fail open). An attacker who can crash
   the sensor lifts its own block. The service restarts in 5 s, so the
   attacker has to verify again and send new evidence.
