# Architecture decisions

Each record states the context, the decision, its consequences and the
alternatives rejected. New decisions get the next number and a line here.
Records are never edited after acceptance; a later ADR supersedes them.

| ADR | Decision | Why, in one line |
|---|---|---|
| [0001](0001-verification-gated-enforcement.md) | Hard-block only sources that completed a TCP handshake | A packet's source address is a claim; a finished handshake is proof |
| [0002](0002-ebpf-xdp-instead-of-kernel-module.md) | eBPF/XDP instead of an out-of-tree kernel module | The verifier rejects unsafe code before it runs, and XDP sees packets first |
| [0003](0003-flow-state-tracking.md) | Track state per flow, not counters per IP | Slow and distributed scans hide under per-IP counters |
| [0004](0004-fast-path-slow-path.md) | Fast path in the kernel, slow path in Python, joined by BPF maps | Reflex in the kernel, judgment in Python |
| [0005](0005-revocable-auditable-enforcement.md) | Every block has an expiry and cites its evidence | Wrong blocks must be explainable and undoable |
| [0006](0006-config-errors-fail-closed.md) | Config errors fail closed; reload keeps last good | v1's silent defaults could make the gateway blockable |
| [0007](0007-direction-free-flow-key.md) | Direction-free flow key, initiator in the record | One record per conversation; initiator decides who is probing |
| [0008](0008-bounded-tiered-tables.md) | Bounded tables, tiered flow eviction, least-evidence source eviction | Memory is attacker-sized; plain LRU can be flushed |
| [0009](0009-verification-from-kernel-tcp-state.md) | Verified only via the kernel's TCP state (tracepoint) | An ACK on the wire is not proof; the kernel's ISN check is |
| [0010](0010-capability-set.md) | Run with CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON, not root, no CAP_NET_RAW | Each capability maps to one kernel action the sensor performs |
| [0011](0011-privilege-split-loader.md) | C loader holds caps only to attach, then drops all; Python has none; fails open | A Python parser bug gains no privilege; a crash can't leave stale blocks |
| [0012](0012-signature-detection-policy.md) | Classify first packets of remote-started flows; alert per source and probe type; egress via tracepoint | One alert per scan, no false scans from our own connections |
| [0013](0013-slow-scan-detection.md) | Slow scans via a second, cheap hour-long ledger; alert only if the fast detector never fired | Catches nmap -T1/-T0 without widening the fast window |
| [0014](0014-fragment-evasion.md) | XDP reports every fragment; userspace flags tiny/overlapping pieces and rebuilds the hidden TCP header | Sees nmap -f and overlap evasions the kernel's reassembly would hide |
| [0015](0015-application-layer-recon.md) | XDP hands up ≤512 bytes of the first 2 segments to watched ports; strict DNS/HTTP parsers in userspace | DNS zone-transfer/ANY/version probes and HTTP scanner tools, paths and sweeps, without turning the ring buffer into a capture |
| [0016](0016-event-logging.md) | Classified events to rotating JSONL files and a hash-chained SQLite DB; hardened paths; logging failure never stops detection | Evidence you can query and check for tampering |
| [0017](0017-attacker-profiles.md) | Per-source profiles with a decaying threat score, identity kept separate, offline GeoIP, passive OS hint | Long view of each attacker for humans and Phase 9's gate, without sending addresses to a third party |
| [0018](0018-desktop-notifier.md) | Notifier runs as the desktop user, follows logs.db read-only, rate-limits pop-ups, builds text from validated fields only | Pop-ups with no root in the user session, no storm, no markup injection |
| [0019](0019-control-channel.md) | CLI ↔ sensor over a 0660 Unix socket; SO_PEERCRED roles; fixed, validated JSON command table; state touched only by the sensor thread | Live status and reload with no network exposure, no shell, no forgeable identity |
| [0020](0020-enforcement-gate.md) | One gate: block only verified high-risk sources, never protected ones; escalating TTL; evidence; circuit breaker; operator unblock | Enforcement a spoofed scan can't turn against the defender, and every block explainable and undoable |
| [0021](0021-service-and-cli.md) | Sensor as a hardened systemd service (user pwdog, NoNewPrivileges); ambient caps handed to the loader then dropped by everyone; one unprivileged `pwdog` CLI | Boot-time service with no capability held after start-up, and one command for operators |
| [0022](0022-test-matrix-and-existing-connections.md) | Scored test matrix (scan types x timings, evasion, hping3, benign, gaps as INFO) with one source per cell; connections open at start-up seeded from /proc/net/tcp | Results you can read and defend; restarts no longer create false scans |
| [0023](0023-no-network-egress.md) | The service may create no IP socket (address-family filter) and its cgroup drops every IP packet (`IPAddressDeny=any`); addresses read over rtnetlink; the sensor reports the sandbox itself | A code-execution bug in the parser can't phone home or exfiltrate; XDP is untouched |
| [0024](0024-udp-scan-detection.md) | UDP scans: XDP reports new (source, port) pairs; a TCX egress program remembers our own UDP (so replies aren't probes) and reports every ICMP port unreachable we send; fast + slow rules; alert-only | `nmap -sU` detected without flagging every DNS server we use, and never turned into a block of a forgeable address |
| [0025](0025-one-command-installer.md) | One installer for every distro family: check the machine before changing anything, build as the user, generate a validated config for this host, keep an existing one, prove the service answers; matching uninstaller | A stranger gets from a fresh machine to a running, verified sensor in one command, or by hand with the same steps documented |
