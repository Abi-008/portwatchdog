# PortWatchdog v2 architecture

PortWatchdog detects network reconnaissance (port scans and probing) against
the host it runs on, and responds in proportion to how much it can prove about
the sender. It is a solo, from-scratch rebuild of a May 2025 team capstone (v1).
v1 is the reference design and the bar to beat; no v1 code is reused.

This file is the running architecture record: one section per module, added in
the phase that builds it. Decisions with real tradeoffs live in
[docs/adr/](docs/adr/README.md).

## The one-sentence design

The kernel drops what is already decided and reports what it sees; Python
decides, and never hard-blocks an address it hasn't proven is real.

## Components

```
            pwdog-lab (10.10.10.0/24)
  attacker ─────────────────────────────▶ NIC (vmxnet3)
                                            │
  ┌─────────────────────── kernel ──────────▼──────────────────────────┐
  │ XDP program (bpf/)                                                 │
  │  1. bounds-checked parse: Ethernet → IPv4/IPv6 → TCP               │
  │  2. source in blocklist map and not expired? → XDP_DROP            │
  │  3. classify TCP flags (SYN / NULL / FIN / Xmas / ACK)             │
  │  4. push compact event → ring buffer map            → XDP_PASS     │
  │ tracepoint sock:inet_sock_set_state → "handshake completed" events │
  └──────────┬──────────────────────────────────────▲──────────────────┘
     events  │ ring buffer                          │ blocklist map (with expiry)
  ┌──────────▼───────────── userspace (src/pwdog/) ─┴──────────────────┐
  │ config_manager  → validated, fail-closed config + live reload      │
  │ flow_table      → per-flow TCP state, per-source evidence, bounded │
  │ detectors       → signature, slow-scan, (fragmentation, DNS/HTTP)  │
  │ gate            → verified? allowlisted? mode? → alert / block     │
  │ logger          → JSONL events (schema v1), audit trail per block  │
  │ profiler, notifier, CLI (after the Dec 14 cut)                     │
  └────────────────────────────────────────────────────────────────────┘
```

Planned module layout (built phase by phase, not all at once):

| Path | What | Phase |
|---|---|---|
| `bpf/` | XDP + tracepoint programs (restricted C, CO-RE) | XDP ingest |
| `src/pwdog/config_manager.py` | Config load, validation, reload | 1 |
| `src/pwdog/flow_table.py` | Flow state + per-source evidence | 1 |
| `src/pwdog/events.py` | Event schema v1 | 1–2 |
| `src/pwdog/signature_scan_detector.py` | Flag-based scan classification | 2 |
| `src/pwdog/slow_scan_detector.py` | Low-and-slow scans | 3 |
| `src/pwdog/gate.py` | Verification-gated enforcement | 9 (pulled ahead) |
| `scripts/verify_env.sh` | Environment check behind `make verify` | 0 |
| `scripts/harness.py` | Scan test harness, run from the attacker VM | 2 |

## Changes from v1 (interview material)

Each row is a deliberate deviation from the original architecture, with the reason.

| v1 | v2 | Why | Record |
|---|---|---|---|
| Auto-block any detected source IP | Hard block only handshake-verified sources; alert-only by default | Spoofed probes made v1 block arbitrary addresses, including the defender's own gateway | ADR-0001 |
| `portwall.c` kernel module + Netfilter hook | eBPF/XDP program | Verifier-checked code, runs before `sk_buff` allocation, no `CAP_SYS_MODULE` | ADR-0002 |
| Per-IP counters in time windows | Per-flow TCP state + per-source evidence | Catches slow scans, fewer false positives from benign bursts | ADR-0003 |
| Python sees every packet; block via CLI subprocess | Kernel fast path, Python slow path, BPF maps between | Line-rate drops; no shell or rule-string parsing on the block path | ADR-0004 |
| Permanent blocks, no record | TTL on every block, evidence chain, revocable | False blocks heal and can be explained | ADR-0005 |
| Runs as root | Capabilities only: `CAP_NET_RAW`/`CAP_BPF`/`CAP_NET_ADMIN` (+ `CAP_PERFMON` for the tracepoint) | Least privilege; fixes v1's "requires root" limitation | Phase 1 |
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
