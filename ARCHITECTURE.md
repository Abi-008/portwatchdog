# PortWatchdog v2 architecture

PortWatchdog detects network reconnaissance (port scans and probing) against
the host it runs on, and responds in proportion to how much it can prove about
the sender. It is a from-scratch rebuild of a May 2025 team capstone (v1), written with
an AI pair-programmer (Claude); see the README's "How this was built".
v1 is the reference design and the bar to beat; no v1 code is reused.

This file is the running architecture record: one section per module, added in
the phase that builds it. Decisions with real tradeoffs live in
[docs/adr/](docs/adr/README.md).

## The one-sentence design

The kernel drops what is already decided and reports what it sees; Python
decides, and never hard-blocks an address it hasn't proven is real.

## Components

Status: all phases of the roadmap (0-11) are built, lab-verified and
merged; Phase 12 is this documentation. The README has the same picture
as Mermaid diagrams, plus the block decision and the privilege timeline.

```
            pwdog-lab (10.10.10.0/24)
  attacker ─────────────────────────────▶ NIC (vmxnet3, native XDP)
                                            │
  ┌─────────────────────── kernel ──────────▼──────────────────────────┐
  │ XDP program (bpf/pwdog.bpf.c)                                      │
  │  1. bounds-checked parse: Ethernet → IPv4/IPv6 (+ext hdrs) → TCP   │
  │  2. source in blocklist map and not expired? → XDP_DROP            │
  │  3. report TCP header / fragment / first 2 payload segments        │
  │     of watched DNS+HTTP flows → ring buffer          → XDP_PASS    │
  │  4. UDP: one event per new (source, port), unless a reply to us    │
  │ TCX egress (same NIC, ADR-0024): our own UDP → udp_out map;        │
  │   ICMP port unreachable we send → "port probed and closed" event   │
  │ tp_btf/inet_sock_set_state → "handshake completed" (verified) and  │
  │                              "we connected out" (local) events     │
  └──────────┬──────────────────────────────────────▲──────────────────┘
     events  │ ring buffer                          │ blocklist map (expiry)
  ┌──────────▼───────────────────── userspace ──────┴──────────────────┐
  │ pwdog-loader (C): attaches, drops ALL capabilities, JSON lines out,│
  │                   block/unblock/stats in (fixed 3-command protocol)│
  │ sensor (Python, zero capabilities after start-up):                 │
  │   flow_table  → per-flow TCP state, per-source evidence, bounded   │
  │   detectors   → signature, slow scan, fragment, DNS/HTTP (app),    │
  │                 UDP scan (fast + slow, alert-only)                 │
  │   profiler    → decaying threat score, identity, GeoIP, TTL hint   │
  │   gate        → connection-bound evidence + verified + protected   │
  │                 + breaker → block with TTL and evidence            │
  │   logger      → JSONL files + hash-chained SQLite logs.db          │
  │   control     → Unix socket, SO_PEERCRED roles, JSON commands      │
  │ pwdog CLI · notifier (desktop user) · systemd unit (user pwdog)    │
  └────────────────────────────────────────────────────────────────────┘
```

Module layout:

| Path | What | Phase |
|---|---|---|
| `bpf/` | XDP + tracepoint programs (restricted C, CO-RE) | XDP ingest |
| `src/pwdog/config_manager.py` | Config load, validation, reload | 1 |
| `src/pwdog/flow_table.py` | Flow state + per-source evidence | 1 |
| `src/pwdog/netset.py` | Allowlist address sets (IPv4/IPv6 CIDR) | 1 |
| `src/pwdog/ingest.py` | Loader process wrapper: typed events from the loader's JSON lines | 1 |
| `src/pwdog/sensor.py` | Main loop: wires ingest, flow table, detectors, profiler, gate, logger, control | 1–11 |
| `src/pwdog/signature_scan_detector.py` | Flag-based scan classification | 2 |
| `src/pwdog/slow_scan_detector.py` | Low-and-slow scans | 3 |
| `src/pwdog/fragment_detector.py` | Tiny/overlapping fragments, hidden-header rebuild | 3 |
| `src/pwdog/udp_scan_detector.py` | UDP port scans: fast, slow and traceroute rules over XDP + ICMP-unreachable evidence; alert-only | ADR-0024 |
| `src/pwdog/app_detector.py` | DNS (AXFR/ANY/version) and HTTP (tools, paths, sweeps, spoof headers) recon | 4 |
| `src/pwdog/logger.py` | Event classification, JSONL files, SQLite `logs.db`, rotation, retention, hash chain | 5 |
| `src/pwdog/logs.py` | Read-only log query tool (`tail`, `query`, `stats`, `verify`) | 5 |
| `src/pwdog/profiler.py` | Attacker profiles: decaying threat score, reputation, identity, offline GeoIP, passive OS hint | 6 |
| `src/pwdog/profiles.py` | Read-only profile viewer (`list`, `show`) | 6 |
| `src/pwdog/control.py` | Control socket server and client: peer-credential roles, validated JSON commands | 8 |
| `src/pwdog/ctl.py` | Control-socket client (`status`, `top`, `profile`, `reload`, `block`, `unblock`, `blocks`, `resume`) | 8–9 |
| `src/pwdog/notifier.py` | Desktop pop-ups from `logs.db`, rate-limited, safe text | 7 |
| `systemd/pwdog-notifier.service.in` | systemd user unit for the notifier (`make install-notifier`) | 7 |
| `scripts/fetch_geoip.sh` | Download DB-IP Lite GeoIP databases (`make geoip`) | 6 |
| `scripts/dns_listener.py` | Lab DNS server that refuses everything (harness target for AXFR) | 4 |
| `src/pwdog/gate.py` | Verification-gated enforcement: rules, protected set, TTL escalation, circuit breaker, evidence | 9 |
| `src/pwdog/privdrop.py` | Sensor drops its own capabilities after the loader attaches (service mode) | 10 |
| `src/pwdog/sockets.py` | Connections open at start-up, from /proc/net/tcp{,6} (never probes) | 11 |
| `src/pwdog/cli.py` | `pwdog`: one command for control, logs, profiles, notifier, sensor | 10 |
| `systemd/pwdog.service` | Hardened system unit, user `pwdog`, ambient caps, no network (ADR-0023), `make install-service` | 10 |
| `src/pwdog/ifaddr.py` | Interface addresses over rtnetlink; probe that reports whether IP sockets are refused | ADR-0023 |
| `scripts/service_config.py` | Makes `/etc/portwatchdog/config.json` from the lab config (paths only) | 10 |
| `scripts/verify_env.sh` | Environment check behind `make verify` | 0 |
| `scripts/harness.py` | Scan test harness and Phase 11 matrix (suites, per-cell sources, latency, FP scoring) | 2–11 |
| `scripts/frag_probe.py` | Overlapping-fragment sender for the harness | 3 |

## Changes from v1 (interview material)

Each row is a deliberate deviation from the original architecture, with the reason.

| v1 | v2 | Why | Record |
|---|---|---|---|
| Auto-block any detected source IP | Hard block only handshake-verified sources; alert-only by default | Spoofed probes made v1 block arbitrary addresses, including the defender's own gateway | ADR-0001 |
| `portwall.c` kernel module + Netfilter hook | eBPF/XDP program | Verifier-checked code, runs before `sk_buff` allocation, no `CAP_SYS_MODULE` | ADR-0002 |
| Per-IP counters in time windows | Per-flow TCP state + per-source evidence | Catches slow scans, fewer false positives from benign bursts | ADR-0003 |
| Python sees every packet; block via CLI subprocess | Kernel fast path, Python slow path, BPF maps between | Line-rate drops; no shell or rule-string parsing on the block path | ADR-0004 |
| Permanent blocks, no record | TTL on every block, evidence chain, revocable | False blocks heal and can be explained | ADR-0005 |
| Config falls back to defaults and overwrites the admin's file | Fails closed at startup with every problem listed; reload keeps last good | Defaults had an empty allowlist; a typo could make the gateway blockable | ADR-0006 |
| Per-IP state could be flushed by flooding | Tiered flow eviction + least-evidence source eviction | Memory is attacker-sized; plain LRU lets a scanner erase its own trail | ADR-0008 |
| Python calls `portwall block-ip` via subprocess as root | Unprivileged Python talks to a capability-dropping C loader over a fixed 3-command protocol | No privileged parser of network input; crash fails open | ADR-0011 |
| Signature detector classifies every packet, unbounded per-IP state | First packet of remote-started flows only, handshake-verified ports withdrawn, bounded LRU state | Fewer false positives; memory can't be exhausted | ADR-0012 |
| Inter-arrival check in the same per-IP window | Separate hour-long ledger; alerts only for scans the rate detector missed; reports gap regularity | `-T1`/`-T0` scans caught without slowing the fast path or raising burst false positives | ADR-0013 |
| Scapy reassembles fragments after capture | XDP reports each piece before the kernel reassembles; userspace flags tiny/overlapping pieces and rebuilds only the TCP header | Sees the evasion itself, and still classifies the scan it hid; no payload copies to flood | ADR-0014 |
| Every packet copied to Python; DNS/HTTP parsed with Scapy layers | Kernel sends ≤512 bytes of the first 2 segments, watched ports only; strict hand-written parsers | Bounded cost per flow; attacker bytes never reach a full protocol library; hex-only across the boundary | ADR-0015 |
| User-Agent and header checks only | Also recon paths and directory-sweep rate, with static assets excluded | Tools fake User-Agents; they can't avoid asking for the paths they guess | ADR-0015 |
| Logs and SQLite rows anyone with access could edit unnoticed | SHA-256 hash chain over every row, verifiable; anchor survives retention | Logs are evidence for blocks (ADR-0005); edits and deletions become visible | ADR-0016 |
| Log paths opened as given | O_NOFOLLOW, 0640/0750, refuse world-writable or symlinked log dir | Symlink planting can't redirect writes; others can't swap the logs | ADR-0016 |
| ipinfo.io lookup for every new attacker IP | Offline DB-IP Lite MMDB lookups; private addresses get a scope, never a guess | No attacker data to a third party; spoofed-source floods can't burn an API quota; works offline | ADR-0017 |
| threat_score only grows; one number | Score decays (24 h half-life); identity (handshake-verified) kept as a separate field | Reassigned addresses fade; Phase 9 needs "how bad" and "is it real" as two answers | ADR-0017 |
| "OS fingerprint" from ipinfo.io (it has none) | Passive initial-TTL estimate + raw-packet tool hints, labelled with confidence | Real signal from packets we already see; honest about TTL being forgeable | ADR-0017 |
| Unbounded `attacker_profiles.json`, rewritten in place | Capped store, lowest-score eviction, atomic 0640 writes, strict load, corrupt file set aside | Floods can't evict the real attacker or fill memory; a crash can't leave half a file | ADR-0017 |
| Root engine finds the GUI user, sets DISPLAY/XDG_RUNTIME_DIR, runs notify-send as them | Notifier runs as the desktop user (systemd user service), reads logs.db read-only | No privileged process inside a user session; a stuck desktop can't slow detection; works on Wayland | ADR-0018 |
| One pop-up per alert, alert text as given | Per-source cooldown with summaries, global cap, high reputation always shown; text from validated fields only, escaped | Scan storms can't bury the important pop-up; attacker strings can't inject markup or links | ADR-0018 |
| CLI → `portwatchdog_interface` → `subprocess.run(["portwall", "block-ip", ip])` as root | CLI → 0660 Unix socket → fixed JSON command table, executed on the sensor's own thread | No shell or rule strings; malformed input gets an error, never a command | ADR-0019 |
| Whoever reaches the socket drives the engine | Kernel peer credentials (SO_PEERCRED) map uid to admin / read / refused; refusals logged | The client can't claim to be someone else; read-only users can't change anything | ADR-0019 |
| Config changes need a restart | `reload` / SIGHUP: validated, live for allowlist/mode/log level, the rest reported as restart-needed | No half-applied settings; a bad file never replaces the good one | ADR-0019 |
| `portwall.c` blocks any detected IP forever via a Netfilter hook | `gate.py` blocks only verified, high-risk, unprotected sources, via the XDP blocklist, with escalating TTLs | Spoofed scans can't trigger blocks; every block expires; no kernel module | ADR-0020 |
| No way to see why an IP was blocked, or to undo it except by hand | Evidence on every block; `ctl blocks/unblock/unblock_all`; stopping the sensor lifts all | Explainable and reversible enforcement | ADR-0020 |
| `portwatchdog.service` runs the engine as root | Unit runs as user `pwdog` with 3 ambient caps, NoNewPrivileges and a strict sandbox; loader and sensor both drop to zero capabilities after attach | A compromise of the running service gets no capability and no way to gain one | ADR-0021 |
| Engine as root with full network access; attacker IPs sent to ipinfo.io | Service may create no IP socket and its cgroup drops every IP packet; addresses read over rtnetlink; `pwdog status` shows the sandbox | The process that parses attacker bytes can't reach the network even if compromised; "no egress" is enforced by the kernel, not just the code | ADR-0023 |
| No UDP scan detection | XDP counts new (source, port) pairs; a TCX egress program filters out replies to our own UDP and reports each ICMP port unreachable we send; alert-only | Catches `nmap -sU` (fast and -T1) without turning every DNS server into a "scanner"; a forgeable UDP source can never be blocked | ADR-0024 |
| Install by hand from a README: root pip, build the kernel module against local headers, `insmod`, edit the interface into the source | `scripts/install.sh` (`make setup`): checks the machine before changing anything, installs per-distro packages, builds as the user, writes a validated config for this host (default-route card, gateway and DNS allowlisted, alert_only), proves the service answers; `pwdog-uninstall` undoes it | A stranger goes from a fresh machine to a running, verified sensor in one command; an install can't leave a half-configured or root-polluted system | ADR-0025 |
| Tested by hand with Nmap timing variants and hping3; "some false positives" | Scored matrix: 6 scan types x T1-T5, evasion tricks, hping3, benign traffic and gaps as INFO, one source address per cell, latency per scan | Every claim about coverage and false positives is a reproducible table | ADR-0022 |
| Restart forgets every open connection | Connections open at start-up seeded from `/proc/net/tcp` | A restart no longer turns busy peers into ACK/Maimon "scanners" | ADR-0022 |
| `portwatchdog` CLI is an exec manager running `portwall` commands | `pwdog` CLI with no privilege: socket requests and read-only files; access through the `pwdog` group | No privileged CLI, nothing to inject into | ADR-0021 |
| Auto-block without limits | Circuit breaker: >20 auto-blocks/minute pauses automation; `alert_only` dry-run reports `would_block` | A mass false positive degrades to alerting instead of cutting the host off | ADR-0020 |
| Gateway and DNS blockable unless the admin listed them | Default gateway and resolvers auto-protected, plus this host and non-unicast addresses | The worst self-inflicted outage can't happen even with an empty allowlist | ADR-0020 |
| Runs as root | Exactly `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`; no `CAP_NET_RAW` (XDP needs no raw socket) | Least privilege; fixes v1's "requires root" limitation | ADR-0010 |
| Flat `src/pwdog-tool/` scripts | Installable `src/pwdog/` package (`pip install -e .`) | Importable, testable, versioned; module names kept 1:1 | Phase 0 |
| No environment checks | `make verify` checks kernel, BTF, NIC driver, toolchain | Those facts decide the XDP toolchain; fail early, not mid-build | Phase 0 |

## Module records

### Phase 0: environment check (`scripts/verify_env.sh`)

- **Purpose.** Read-only check that a machine can build and run the XDP side.
  Prints `[PASS]`/`[WARN]`/`[FAIL]` per check with a fix line; exits 1 on any FAIL.
- **Checks.** Kernel >= 5.8 (fail) / >= 6.6 (pass, vmxnet3 native XDP); BTF at
  `/sys/kernel/btf/vmlinux`; lab NIC driver via sysfs (`ethtool -i` fallback)
  and native vs generic XDP; clang >= 14, llvm-strip, a *working* bpftool,
  libbpf headers; BPF JIT; Python >= 3.12 and venv; setcap/getcap.
- **Security notes.** Never needs sudo, writes nothing. The interface name is
  user input that becomes a sysfs path and an ethtool argument, so it is
  validated against `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$` (no `/`, no leading `-`).
- **Tests.** `tests/test_verify_env.py` builds a fake machine (fake BTF, sysfs,
  headers, stub tools on a hermetic PATH) and covers the target lab, missing
  BTF, e1000, old kernels, broken bpftool wrapper, missing/old clang, missing
  headers, and hostile interface names.
- **Logging.** `make env-report` saves the output to `notes/env-report.txt`,
  committed so the build decisions it drives are on record.

### Phase 1: allowlist sets (`src/pwdog/netset.py`)

- **Purpose.** Immutable set of IPv4/IPv6 networks with membership tests; backs the allowlist.
- **Security notes.** Strict CIDR parsing: host bits set is an error, entries
  wider than /8 (v4) or /16 (v6) are refused, all bad entries reported at once.
  IPv4-mapped IPv6 addresses match their IPv4 entry, so `::ffff:10.0.0.1`
  can't slip past an allowlist written in IPv4.
- **Tests.** `tests/test_netset.py`.

### Phase 1: configuration (`src/pwdog/config_manager.py`, `config/config.json`)

- **Purpose.** Load and validate schema v1, hand out immutable snapshots, live reload.
- **Schema v1.** `version` (required, 1), `interface` (required), `mode`
  (`alert_only` default | `enforce`), `allowlist` (CIDRs), `flow_table`
  {`max_flows` 65536, `max_sources` 16384, `pre_handshake_timeout` 30,
  `unverified_timeout` 120, `verified_timeout` 600, `source_timeout` 3600}, `log_level`.
- **Security notes (ADR-0006).** Fail closed; unknown/duplicate keys,
  NaN/Infinity, bool-as-int, world-writable, non-regular (FIFO, directory) and
  >1 MiB files refused; checks on the open fd, opened non-blocking.
- **Tests.** `tests/test_config_manager.py`, including reload keeping the last good snapshot.

### Phase 1: flow table (`src/pwdog/flow_table.py`)

- **Purpose.** Per-flow TCP handshake state plus per-source evidence that detectors read.
- **Design.** Direction-free key (ADR-0007); tiered, bounded eviction and
  least-evidence-of-32 source eviction (ADR-0008); VERIFIED only through
  `mark_verified()` from the kernel tracepoint (ADR-0009).
- **Tests.** `tests/test_flow_table.py`: handshake states, NULL/FIN/Xmas/ACK
  probes, SYN flood can't evict a verified flow, scanner survives the
  source-flush attack (and the break-it test shows plain LRU would lose it),
  per-tier expiry, slow scan accumulating across flow expiry, per-source port cap.
- **Logging.** Eviction and expiry counters in `FlowTable.counters`; they feed
  the logger in Phase 5.

### Phase 1: XDP ingest (`bpf/pwdog.bpf.c`, `bpf/pwdog_loader.c`, `src/pwdog/ingest.py`, `src/pwdog/sensor.py`)

- **Purpose.** Kernel fast path: bounds-checked Ethernet/VLAN/IPv4/IPv6/TCP
  parse, blocklist drop, one ring-buffer event per TCP segment (flags, TTL,
  IP ID, window, fragment bits). `tp_btf/inet_sock_set_state` reports
  SYN_RECV → ESTABLISHED as a verified source (ADR-0009). Python reads events
  and feeds the flow table; `make run` logs them as JSON lines.
- **Privilege (ADR-0010, ADR-0011).** Only `pwdog-loader` has capabilities,
  and only until attach; then it drops all of them. XDP is link-attached, so
  the host fails open if the loader dies.
- **Security notes.** Every header read is bounds-checked (the verifier
  enforces it); IHL < 5, TCP doff < 5 and truncated headers are counted as
  malformed and passed, never trusted. Blocks always expire. The stdin command
  protocol is fixed-form and length-limited; Python validates addresses and
  TTLs before sending, the loader validates again.
- **Limits (tracked).** Ingress only; one VLAN tag. (Phase 3 added fragment
  events and IPv6 extension-header walking.)
- **Tests.** `tests/test_ingest.py` (strict parsing of loader output);
  `tests/test_bpf_integration.py`, 9 kernel tests in private network
  namespaces (`make test-bpf`).
- **Logging.** Loader `stats` counters: packets, tcp_events, ringbuf_full,
  block_drops, malformed, fragments, non_tcp, verified. The sensor polls
  them every 5 s; `pwdog status` shows them with their age, and every 10
  minutes (and at exit) they go to the journal and the log as
  `loader_stats`. (Until the ADR-0023 lab run, `status` asked for them and
  showed the answer to the *previous* request, so they could be hours old.)

### Phase 2: signature detection (`src/pwdog/signature_scan_detector.py`, `scripts/harness.py`)

- **Purpose.** Turn probe flags into alerts: `syn_scan`, `fin_scan`,
  `null_scan`, `xmas_scan`, `maimon_scan`, `ack_scan`, `invalid_flags`.
  Each alert carries distinct ports, sample ports, probe count, duration,
  observed TTL and window values (nmap's `-sS` probes show window 1024), and
  whether the source is allowlisted.
- **Design (ADR-0012).** First packet of remote-started flows only;
  threshold/window/cooldown from `detection.signature` in the config;
  verified handshakes withdraw their port; egress-aware through the tracepoint's
  SYN_SENT → ESTABLISHED event; tracepoint filtered to our network namespace.
- **Security notes.** State bounded (LRU over source × type, ≤1024 ports
  each). Alerts don't block: enforcement waits for the gate (Phase 9).
- **Tests.** Unit (classification table, thresholds, cooldown/doubling,
  client vs scanner, outbound replies, bounds); kernel e2e (Xmas probes →
  alert through the real pipeline; outbound connection → `local_established`);
  harness: 9 scenarios scored against the sensor log (`make score`).
- **Logging.** Alerts are JSON lines with `"event":"alert"` and a wall-clock
  `wall` field for cross-VM scoring; `make run-log` saves them to
  `notes/harness/sensor.jsonl`.
- **Known misses.** Slow scans (Phase 3), distributed scans, UDP scans (out of scope).

### Phase 3: behavioral detection (`src/pwdog/slow_scan_detector.py`, `src/pwdog/fragment_detector.py`, `bpf/pwdog.bpf.c`)

- **Purpose.** Catch the two classic ways around a rate/flag detector:
  slow timing (`slow_scan`) and IP fragmentation (`tiny_fragment`,
  `fragment_overlap`, plus the scan the fragments hid, marked
  `via_fragments`).
- **Design.** Slow scans (ADR-0013): hour-long per-source ledger, alerts only
  for scans that span more than the fast window and never tripped the fast
  detector; reports mean gap and its coefficient of variation. Fragments
  (ADR-0014): XDP emits one `fragment` event per piece with 24 payload bytes;
  userspace tracks piece ranges per datagram, flags tiny first fragments and
  overlaps, and rebuilds TCP bytes 0..13 into a probe for Phases 2/3.
- **Kernel changes.** Fragment events (IPv4, and IPv6 Fragment header);
  IPv6 extension headers walked (≤6); TCP header bounded by the IP length,
  which fixed Phase 1 reading Ethernet padding as flags in 8-byte first
  fragments. New stat `ipv6_ext`; `fragments` now counts reported pieces.
- **Security notes.** Fragment bytes cross to Python only as hex and are
  length-checked again in `ingest.py`. All new state is bounded (sources,
  ports, datagrams, pieces) and expires (30 s for fragments, 1 h for slow).
  Still alert-only.
- **Tests.** `tests/test_slow_scan_detector.py`, `tests/test_fragment_detector.py`,
  new ingest/config cases; 16 kernel tests, including an end-to-end
  `nmap -f`-shaped scan and an overlap through the real pipeline; harness
  scenarios `slow`, `frag`, `overlap` (12 in total).
- **Logging.** Slow alerts add `probe_types`, `mean_gap`, `gap_cv`;
  fragment alerts add `datagrams`; `--packets` logs `fragment` records.
- **Known misses (Phase 3).** Scans slower than one probe per 450 s (fewer than 8 in
  an hour); distributed scans; overlaps beyond the first 24 bytes are still
  flagged, but the rebuilt header uses the first copy.

### Phase 4: application-layer detection (`src/pwdog/app_detector.py`, `bpf/pwdog.bpf.c`)

- **Purpose.** Recon that asks services questions: `dns_zone_transfer`,
  `dns_any_query`, `dns_version_probe`, `http_scanner_ua`,
  `http_recon_path`, `http_path_sweep`, `http_spoof_header`.
- **Design (ADR-0015).** XDP emits `payload` events (≤512 bytes, IP-length
  bounded) for UDP/TCP to ports in `detection.app.dns_ports`/`http_ports`,
  first 2 data segments per TCP flow (LRU map). Python parses DNS questions
  and HTTP request heads strictly and counts findings per source and type.
- **Security notes.** Payload bytes cross as hex and are re-validated; parsers
  reject malformed input instead of guessing; every string kept in an alert is
  clipped to 120 printable characters; all state bounded (LRU sources, ≤4096
  items each, windows). Port lists validated by config and again by the loader.
- **Tests.** `tests/test_app_detector.py`; 22 kernel tests in total, including
  payload watch-lists, two segments per flow, padding, the 512-byte cap and an
  end-to-end DNS + HTTP run; harness scenarios `dns_axfr`, `dns_any`,
  `dns_version`, `dirb`, `nikto`, `nse`, `spoof` (19 in total).
- **Logging.** Alerts carry `query` (DNS), `method`, `path`, `user_agent` or
  `header` (HTTP), `distinct` and the last 5 `samples`. Loader stat `payloads`.
- **Known misses.** No TCP stream reassembly (junk-first or split requests);
  HTTPS; DNS over non-watched ports.

### Phase 5: logger (`src/pwdog/logger.py`, `src/pwdog/logs.py`)

- **Purpose.** Keep every record as evidence: v1's four categories
  (`detected_scans.log`, `network_logs.log`, `blocked_ips.log`,
  `tool_logs.log`), plus SQLite `logs.db` for queries, with alert severity.
- **Design (ADR-0016).** The sensor's `emit()` writes each record to stdout
  and to `EventLog`. Records are classified, hash-chained, and written to the
  category file and the `events` table. Files rotate by size; rows and old
  files are pruned by age at start-up and hourly. `python -m pwdog.logs`
  (and `make logs`) gives tail, query, stats and verify, all read-only.
- **Security notes.** Hash chain (edits, deletions and reordering are
  detectable; anchor kept across pruning). `O_NOFOLLOW`, private
  permissions, refuses unsafe directories. Parameterised SQL. Fails closed
  at start-up; write errors later are counted and never stop detection.
- **Tests.** `tests/test_logger.py` (19 cases), config validation, and the
  kernel end-to-end test checking the database, file and chain.
- **Logging.** The sensor's `stopped` record reports `log_errors`.
- **Known limits.** Truncation of the newest rows, or a full chain rewrite,
  by someone with write access needs off-host copies (Phase 10/12).


### Phase 6: attacker profiler (`src/pwdog/profiler.py`, `src/pwdog/profiles.py`)

- **Purpose.** One profile per alerting source: what it did and when, a
  threat score and reputation, whether its address is proven, where it is,
  and what it runs. The long view Phase 9's gate and a human need.
- **Design (ADR-0017).** The sensor passes every alert to `Profiler.observe`
  and stamps the alert with the source's `threat_score`, `reputation` and
  `identity`. Score: severity weight (30/15/5), x2 for a new alert type,
  exponential decay with a 24 h half-life, capped at 100; levels at 30 and
  70 emit `reputation` events. Kernel-verified handshakes set `identity`.
  Geo from offline DB-IP Lite files (`make geoip`); TTL/window samples give
  a passive OS and tool hint. Saved atomically to
  `logs/attacker_profiles.json`; `make profiles` shows it.
- **Security notes.** No outbound lookups. Bounded store with lowest-score
  eviction (spoofed floods can't push out the real attacker). `O_NOFOLLOW`,
  0640, atomic rename, strict typed load; corrupt store moved aside.
  GeoIP files must not be writable by others. Strings from the database are
  length-capped.
- **Tests.** `tests/test_profiler.py` (21 cases: scoring, decay, levels,
  identity, eviction, bounds, OS hint, GeoIP on generated MMDB files,
  persistence, symlink refusal, CLI), config validation, and the kernel
  end-to-end test checking the alert's score, the reputation event and the
  stored profile.
- **Logging.** `reputation` events go to `detected_scans.log` and `logs.db`
  as `reputation_change`; `profiler_warning` events (missing GeoIP, damaged
  store, failed save) go to `tool_logs.log`. `stopped` reports profile
  count and evictions.
- **Known limits.** Lab addresses are private, so live geo is only seen on a
  public sensor. DB-IP Lite is city-level and monthly. Whole-file JSON
  rewrites suit thousands of profiles, not millions (SQLite then).

### Phase 7: notifier (`src/pwdog/notifier.py`, `systemd/pwdog-notifier.service.in`)

- **Purpose.** Tell the person at the desktop, as it happens: alerts and
  sources turning medium/high risk, as desktop pop-ups with a sound for high.
- **Design (ADR-0018).** A separate process in the user's session follows
  `logs.db` read-only, decides what to show (`Policy`: min severity,
  per-source cooldown with "still scanning" summaries, global per-minute
  cap with an "alert storm" notice, high reputation always shown), and calls
  `notify-send`/`paplay` with argv lists. `make notify` runs it in a
  terminal; `make install-notifier` makes it a systemd user service.
- **Security notes.** No privilege, no network (unit allows only AF_UNIX),
  no shell. Pop-up text comes only from validated fields (fixed type names,
  parsed address, numbers) and is escaped, so attacker strings can't inject
  markup or links. Bounded state.
- **Tests.** `tests/test_notifier.py` (14 cases: text safety and injection,
  cooldown and summaries, storm cap, high bypass, bounded state, read-only
  follower without replay, notify-send argv via fake binaries, console
  fallback, failure reporting, end to end from a real `logs.db`), config
  validation.
- **Logging.** Its own messages go to stderr (the journal under systemd).
  It writes nothing to the sensor's logs.
- **Known limits.** About a second of delay. Needs read access to `logs/`;
  no pop-ups with nobody logged in (the logs still have everything).

### Phase 8: control channel (`src/pwdog/control.py`, `src/pwdog/ctl.py`)

- **Purpose.** Let an operator ask the running sensor what it is doing and
  change it without a restart: `status`, `top`, `profile`, `reload` now;
  `block`/`unblock` in Phase 9.
- **Design (ADR-0019).** `ControlServer` listens on a 0660 Unix socket in a
  0750 directory. Its thread accepts, reads `SO_PEERCRED`, assigns a role,
  parses one JSON line against the command table and queues the request;
  the sensor loop runs `serve_pending()` between events and answers.
  `Live` holds the reloadable settings. `pwdog.ctl` is the client
  (`make status`).
- **Security notes.** Unix socket only; kernel-attested identity; strict
  per-command validation; no shell; bounded clients, sizes, queue and time;
  stale-socket handling that never deletes a non-socket; fails closed on an
  unsafe directory or a second sensor. Refusals and denials are logged.
- **Tests.** `tests/test_control.py` (36 cases: protocol validation and
  rejections, round trip, permissions, garbage and oversized input, answer
  timeout, client limit, stale/live/non-socket paths, unsafe directory,
  long path, another uid refused by permissions and by peer credentials,
  read-only role denied `reload`, reload semantics, CLI). Kernel end-to-end
  test queries `status`, `top`, `profile` and `reload` on a live sensor.
- **Logging.** `control_listening`, `control_refused`, `control_denied`,
  `config_reload` (with who and what changed) go to `tool_logs.log`.
- **Known limits.** Roles are per uid (a group-based admin set comes with
  the Phase 10 service). Replies wait up to 0.5 s for the main loop.

### Phase 9: enforcement gate (`src/pwdog/gate.py`; XDP blocklist from Phase 1)

- **Purpose.** Turn detection into protection without ever becoming a
  weapon: drop traffic from sources that have proven both that they are
  attacking and that their address is real.
- **Design (ADR-0020).** After each alert (and when a high-risk source
  completes a handshake) `Gate.consider` checks: mode enforce, connection
  score high (only alerts from payloads on kernel-verified flows count;
  lab finding, ADR-0020 amendment), identity verified, not protected, circuit breaker closed. A block
  goes to the loader's `block <ip> <ttl>` (ADR-0011) and into the XDP map,
  where packets from that source are dropped before the stack. TTL 600 s,
  doubling per repeat offence; only automatic blocks are offences, manual
  ones never escalate a later TTL (ADR-0020 amendment 2). `alert_only` logs
  `would_block` instead. Every emitted record carries one `wall` time, the
  same on stdout and in the database.
  Operator commands via the control socket; block pop-ups via the notifier.
- **Security notes.** Spoofable sources and forgeable evidence (port scans, segments outside a verified flow) never cause a block; allowlist, own
  addresses, gateway, resolvers and non-unicast addresses never blocked,
  manually or automatically; bounded active blocks and offence table;
  automation pauses on a block storm; every decision logged with evidence;
  fail open on expiry and on sensor exit.
- **Tests.** `tests/test_gate.py` (26 cases: manual blocks are not offences, forged scans then an
  innocent connection never block, bound evidence decays, the rule, spoofed never
  blocked, late verification, medium not enough, no double block,
  protected/allowlisted/non-host addresses, TTL escalation and cap,
  unblock/unblock_all, expiry, alert_only dry run, circuit breaker and
  resume, block limit, manual evidence, gateway/DNS discovery); config and
  notifier cases; 3 kernel tests: Nikto-style requests over real
  connections are dropped by XDP and `unblock` restores them; forged scans
  and forged HTTP segments from a verified address don't block; a
  spoofed-only high-risk source and an allowlisted one are never blocked.
- **Logging.** `block`, `would_block`, `unblock`, `block_refused`,
  `enforcement_paused`/`resumed` and the loader's `loader_expired` go to
  `blocked_ips.log` and `logs.db`.
- **Known limits.** Blocks and offence counts don't survive a restart (fail
  open). A scanner that never completes a handshake is never blocked.

### Phase 10: service and CLI (`systemd/pwdog.service`, `src/pwdog/privdrop.py`, `src/pwdog/cli.py`)

- **Purpose.** Run the sensor at boot as a service with the least privilege
  the kernel allows, and give operators one command.
- **Design (ADR-0021).** systemd starts the sensor as user `pwdog` with
  CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON as ambient capabilities, under
  NoNewPrivileges. The loader inherits them; no_new_privs allows that
  because nothing is gained. The loader attaches and drops all, as before.
  The sensor then drops all of its own capabilities before starting any
  thread, since capabilities are per thread, and proves the drop from
  /proc. Code is root-owned in /opt, the config is root:pwdog 0640 in
  /etc/portwatchdog, and logs and the socket are in 0750 systemd
  directories. `pwdog` dispatches to ctl/logs/profiles/notifier/sensor.
- **Security notes.** No capability is held by any service process after
  start-up. A failed drop stops the sensor. The service can't modify its
  code or config. The syscall filter, address-family limits and W^X
  memory are enforced. The CLI needs no privilege, and group membership
  gates the socket and logs.
- **Tests.** `tests/test_privdrop.py`: parsing; drop leaves nothing and
  sets no_new_privs; refuses in a threaded process. `tests/test_cli.py`:
  config resolution, dispatch, the service config generator, unit file
  capabilities and directories. 2 kernel tests run the sensor exactly
  like the unit (setpriv: uid 65534, ambient caps, bounding set, no_new_privs,
  file-capped loader in a netns):
  - with ambient caps it detects scans and answers the socket, and both
    processes end with zero capabilities;
  - without them the loader can't load BPF and the sensor exits.
  A group member reads a live WAL logs.db read-only (checked by hand).
- **Logging.** The `started` event records `capabilities_dropped` and `uid`.
- **Known limits.** Install needs sudo once. Group membership needs a
  re-login. The service and `make run` can't run at the same time.
- **Network lockdown (ADR-0023, after Phase 12).** The unit allows only
  AF_UNIX and AF_NETLINK sockets and sets `IPAddressDeny=any`, so the
  service can neither create an IP socket nor send an IP packet.
  `src/pwdog/ifaddr.py` reads interface addresses over rtnetlink instead
  of an AF_INET ioctl. The sensor probes its own sandbox after the
  capability drop and reports `ip_sockets_refused` in `started` and
  `pwdog status`. `PrivateNetwork` is rejected: the empty namespace has no
  NIC to attach XDP to. Tests: `tests/test_ifaddr.py`, unit settings in
  `tests/test_cli.py`, and a kernel test running the sensor under a
  seccomp filter (`tests/no_inet.py`) like the unit's. `make check-sandbox`
  proves each layer on the VM.

### Phase 11: test matrix and false-positive tuning (`scripts/harness.py`, `src/pwdog/sockets.py`)

- **Purpose.** Measure coverage, speed and false positives, not just "it fires".
- **Design (ADR-0022).** The harness has these suites:
  - `matrix`: 6 TCP scan types x T1-T5.
  - `evasion`: decoys, fragments, padding, source port 53, bad checksums,
    the rate boundary, under-threshold, and UDP/SCTP/IP-protocol as INFO.
  - `hping`: hand-made flag sets, ECN, retries, ICMP/UDP as INFO.
  - `benign`: browsing, page-heavy visit, health checks, few ports, DNS,
    retries.
  - `local`: the sensor host's own internet traffic.
  - `core`: the 19 regression scenarios.

  Each spoofed cell has its own lab address (a /32 alias on Kali while it
  runs), so detector state never leaks between cells. Scoring:
  - per scenario: its own sources and window, exact expected types, and
    time to first alert;
  - stray alerts from unused addresses fail the run.
- **False positives fixed.** On a restart, open connections looked like
  ACK/Maimon probes. The sensor now seeds them from /proc/net/tcp{,6} at
  start-up: never probes, no identity credit.
- **Tests.** `tests/test_sockets.py`: parser, IPv6 and mapped addresses,
  closing states, the real table, seeded flows yield no probes.
  `tests/test_harness.py`: per-source cells, decoys, INFO, stray, local,
  pool scope, matrix completeness. Kernel test: 12 held connections plus a
  restart raise no alert (`maimon_scan` without the fix).
- **Results.** Cloud dry run `notes/harness/matrix-cloud.md`: 44/44,
  detection 37/37, 0 benign alerts, median 0.1 s to first alert. Lab run
  in `notes/harness/`.
- **Known limits.** UDP, SCTP, IP-protocol and ICMP discovery are not
  detected (INFO rows). A flow evicted after 600 s of total silence, then
  closed by its peer, looks new.

### Phase 12: documentation (`README.md`, `docs/THREAT-MODEL.md`, `docs/WRITEUP.md`)

- **README:**
  - what it does, and the results with numbers from the lab runs;
  - Mermaid diagrams of the data path, the block decision and the
    privilege timeline;
  - quick start and plainly stated limits.
- **Threat model:**
  - assets and adversaries, with what each can and can't do;
  - nine attack surfaces with their mitigations and ADRs, including the
    four flaws testing found;
  - an evasion table and the residual risks.
- **Write-up:** resume bullets, a 30-second and a 2-minute pitch, the
  testing stories, the v1 → v2 summary, numbers to remember and known
  limits. Deeper interview Q&A lives in the separate study guide.
- **Checks:** every relative link resolves (checked by script). Commands
  and numbers were checked against the live service on pwdog-dev.

### After Phase 12: UDP scan detection (`src/pwdog/udp_scan_detector.py`, `bpf/pwdog.bpf.c`, `bpf/pwdog_loader.c`)

- **Purpose.** Close the biggest gap the Phase 11 matrix recorded:
  `nmap -sU` and hand-made UDP sweeps were invisible.
- **Kernel (ADR-0024).**
  - XDP: every unfragmented UDP datagram becomes an event (no payload) at
    most once a second per (source, destination, port), unless it answers
    a datagram we sent (`udp_is_reply`, 180 s).
  - New `pwdog_egress` (TCX egress, same NIC, link-based so it detaches
    with the loader): records our outbound UDP in `udp_out`, and reports
    every ICMP/ICMPv6 port unreachable we send with the quoted probe's
    addresses and ports. Never drops; returns `TCX_NEXT`.
  - `udp_on` is set only after egress attaches: no egress, no UDP events
    (a resolver's answers would otherwise look like a scan). The loader
    retries without the egress program on kernels without TCX.
  - New counters: `udp_events`, `udp_replies`, `unreach`, `egress_udp`.
- **Userspace.** `UdpEvent` / `UnreachEvent` parsed strictly in
  `ingest.py`; the sensor counts only datagrams to this host's unicast
  addresses; `UdpScanDetector` raises `udp_scan` (10 ports / 60 s,
  doubling re-alert), `udp_slow_scan` (8 ports / hour, fast rule silent)
  and `udp_traceroute` (low). Config section `detection.udp`. Alerts carry
  `closed_ports`, `empty_datagrams` and `source_verifiable: false`.
  `pwdog status` shows the egress state and UDP counters.
- **Security.** Alert-only by construction: the gate acts only on
  connection-bound TCP evidence (ADR-0020), so no UDP alert can block,
  in any mode. Same capabilities and sandbox as before.
- **Tests.** `tests/test_udp_scan_detector.py` (20); kernel tests: one
  event per port per second, ICMP unreachable with the quoted ports, IPv6
  (skipped on kernels without IPv6), answered and late-answered lookups
  produce nothing, a UDP scan in enforce mode alerts and blocks nothing.
  Harness: suite `udp`, `local --udp-peer`; the old UDP INFO rows
  (`udp`, `hp_udp`) are scored now.
- **Results.** Lab: UDP suite 15/15, full regression 85/85, 0 false
  positives, median 0.2 s, `-T1` at 135 s, `ringbuf_full` 0
  (`notes/harness/results-udp.md`, `results-full-udp.md`).

### After Phase 12: installer (`scripts/install.sh`, `scripts/uninstall.sh`, `docs/INSTALL.md`)

- **Purpose.** Anyone on a common Linux distro installs PortWatchdog with
  one command, or by hand with every step explained (`docs/INSTALL.md`).
- **Flow (ADR-0025).** Machine check (CPU, kernel >= 5.8, BTF, systemd,
  lockdown, card and its XDP support) → packages (apt, dnf, pacman,
  zypper) → toolchain check (bpftool that runs, clang >= 14, libbpf >= 1.3,
  Python >= 3.12) → build as the user → optional GeoIP → config for this
  host → system install → start and wait for `status` over the socket.
- **Config.** `scripts/service_config.py` gained `--interface`,
  `--clear-allowlist`, `--allow` and `--mode`; the result is validated by
  the sensor's loader. An existing `/etc/portwatchdog/config.json` is kept
  unless `--reconfigure` (dated backup). `make install-service` (lab) runs
  the same script with the lab config as is.
- **Security.** `/etc/os-release` is parsed as text, never sourced; the
  interface name is validated before it reaches a path or a command; root
  is used only for system paths; packages come only from the distro's
  repositories; the service venv installs only the wheels just built
  (`--no-index`). No `curl | bash` path is documented.
- **Uninstall.** `pwdog-uninstall` keeps config, logs and the pwdog user;
  `--purge` removes them; `--dry-run` lists; it checks no XDP program is
  left on the card.
- **Tests.** `tests/test_install.py`: distro → package manager and
  package lists, a hostile os-release not executed, default-route card,
  allowlist from gateways and resolv.conf (loopback and junk dropped), bad
  arguments refused before any step, machine-check refusals (old kernel,
  CPU), uninstall dry run. End to end: fresh Ubuntu 24.04 systemd
  containers as user, via `sudo` and as root; `nmap -sS` from a second
  container raised `syn_scan` alerts.

