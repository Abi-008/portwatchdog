# PortWatchdog v2: project write-up

For a resume, a portfolio page and interviews. Every number here comes from
a scored lab run in `notes/harness/` or from the test suite. Every design
claim links to the ADR that records the decision and the options that were
rejected.

## Resume bullets

Pick 3-4.

- Built **PortWatchdog v2** with an AI pair-programmer, a host-based
  reconnaissance detector on Linux with **eBPF/XDP** (C, CO-RE) and Python.
  I set the requirements, ran the lab and scored the results. It detects 6 TCP scan types at
  all Nmap timing templates, plus fragmentation evasion, DNS zone-transfer
  attempts and web scanners. Median **0.2 s** to alert, **0 false
  positives** in 12 benign-traffic scenarios, **0 dropped events** under
  attack traffic.
- Designed **verification-gated enforcement**. A source is blocked only on
  evidence carried inside TCP connections the kernel confirmed
  (tracepoint on the TCP state machine), so forged packets can trigger
  alerts but never blocks. Closed v1's flaw where spoofed scans could
  block the defender's own gateway.
- Ran the sensor with **zero Linux capabilities in steady state**:
  - a hardened systemd service (non-root user, ambient capabilities
    under NoNewPrivileges, seccomp filter, `systemd-analyze security`
    1.3);
  - a C loader that drops all privileges after attaching the XDP
    program;
  - no network for the service at all: no IP sockets (seccomp) and every
    IP packet of its cgroup dropped (cgroup BPF), while XDP keeps
    watching the interface.

  v1 ran as root with an out-of-tree kernel module.
- Wrote a **scored adversarial test matrix**: 85 scenarios covering scan
  types × timings, decoys, fragments, bad checksums, hping3 probes, benign
  traffic, UDP scans and explicit coverage gaps. Each scenario uses its own source
  address and reports time to first alert. It found 4 real flaws, which
  were fixed before release. 515 automated tests, 35 of which load the
  real XDP program in network namespaces.
- Recorded **25 architecture decision records**. They cover the
  tamper-evident SHA-256 hash-chained event log, the peer-credential-
  authenticated control socket, offline GeoIP enrichment and
  rate-limited desktop alerting.

## 30-second pitch

> PortWatchdog detects port scans and probing against a Linux host. I
> rebuilt it from a team project, working with an AI pair-programmer: I
> set the requirements and ran the lab, and the AI wrote most of the code. The old version blocked any
> address it detected, and scan packets can be forged, so an attacker
> could make it block your own gateway. The new one runs an eBPF program
> in the network driver for speed. It only blocks a source when the
> kernel itself confirms the TCP handshake and the malicious requests
> arrived inside that connection. Forged packets get you an alert, never
> a block. In the lab it catches every TCP scan type at every Nmap speed,
> with zero false positives on normal traffic, and it runs with no
> privileges after start-up.

## Two-minute version

1. **The problem.** v1 auto-blocked any detected source from a root kernel
   module, forever. Scan packets don't prove who sent them, so v1 was a
   tool for blocking arbitrary addresses ([ADR-0001](adr/0001-verification-gated-enforcement.md)).
2. **The fast path.**
   - XDP runs in the driver before the kernel allocates a socket buffer.
   - It drops blocked sources and reports compact events through a ring
     buffer: headers, fragments, and the first 2 payload segments of
     DNS/HTTP flows.
   - The BPF verifier proves memory safety, and the program needs no
     kernel module ([ADR-0002](adr/0002-ebpf-xdp-instead-of-kernel-module.md),
     [0004](adr/0004-fast-path-slow-path.md)).
3. **Proof of identity.**
   - A tracepoint on `inet_sock_set_state` reports when the kernel's own
     TCP state machine reaches ESTABLISHED.
   - The sensor never infers verification from packets it saw, because
     a final ACK can be forged blind
     ([ADR-0009](adr/0009-verification-from-kernel-tcp-state.md)).
4. **Detection.**
   - Only the first packet of flows that a remote started and that
     aren't verified are judged. That is how normal clients avoid false
     positives ([ADR-0012](adr/0012-signature-detection-policy.md)).
   - A second, hour-long ledger catches `-T1` scans
     ([0013](adr/0013-slow-scan-detection.md)).
   - Fragments are seen before reassembly, and the hidden TCP header is
     rebuilt ([0014](adr/0014-fragment-evasion.md)).
   - Strict hand-written DNS and HTTP parsers catch recon by what it asks
     for, not by its User-Agent ([0015](adr/0015-application-layer-recon.md)).
5. **Enforcement.** One gate decides every block
   ([ADR-0020](adr/0020-enforcement-gate.md)):
   - enforce mode;
   - a high connection score, from payloads inside verified connections;
   - a verified identity;
   - the address is not protected (the gateway, DNS and this host are
     automatic);
   - the circuit breaker is closed.

   Blocks expire with escalating TTLs, carry their evidence, and can be
   undone.
6. **Least privilege** ([ADR-0021](adr/0021-service-and-cli.md)):
   - three capabilities for about a second, then none;
   - a hardened systemd unit with no network access: the process that
     parses attacker bytes can't phone home even if compromised
     ([ADR-0023](adr/0023-no-network-egress.md));
   - a CLI with no privilege, over a socket authenticated by kernel peer
     credentials ([0019](adr/0019-control-channel.md)).
7. **Proof.** A scored matrix of 85 scenarios, with 0 false positives,
   explicit gaps and latency per scan
   ([ADR-0022](adr/0022-test-matrix-and-existing-connections.md)).

## What testing found (the best interview stories)

Each was found by the lab or the matrix, reproduced in a test, then fixed.

| # | What happened | Why it mattered | Fix |
|---|---|---|---|
| 1 | Forged scans "from" a client, then that client's ordinary connection, got the client blocked | The gate trusted a *verified address* and *any* evidence: proof of identity wasn't tied to proof of behaviour | Block only on alerts from payloads inside kernel-verified connections. Port scans never block ([ADR-0020](adr/0020-enforcement-gate.md) amendment) |
| 2 | 0.7 s after `unblock`, a stray late request re-blocked the source with a doubled TTL | The decaying score stayed high, so any alert, even a forged one, re-triggered the gate on old evidence | Re-block only on connection-bound evidence newer than the last block or unblock |
| 3 | After a sensor restart, peers closing their existing connections raised `maimon_scan` | An empty flow table makes every FIN+ACK look like the first packet of a flow | Seed open connections from `/proc/net/tcp` at start-up ([ADR-0022](adr/0022-test-matrix-and-existing-connections.md)) |
| 4 | After about 20k connections, an HTTP request with a spoofed header went undetected | The kernel's per-flow payload budget outlived the connection, so a reused source port hid every later request. Also a deliberate evasion (`curl --local-port`) | A new SYN resets the budget, in the XDP program |

Also found and fixed in earlier phases:
- Nikto 2.6 sends a Chrome User-Agent, so it is caught by its paths.
- Kali's conntrack drops overlapping fragments, so the probe sends them
  through AF_PACKET.
- Under `NoNewPrivileges` the loader's file capabilities are ignored.
  That is the reason for the ambient-capability design.
- Re-running `make install-service` didn't restart the service, so it
  kept running old code.

## v1 → v2 in one table

| Area | v1 (team, 2025) | v2 (rebuild with an AI pair-programmer) |
|---|---|---|
| Capture | Scapy, every packet copied to Python, root | XDP in the driver, compact events, zero capabilities after start-up |
| Blocking | Root kernel module + Netfilter hook, any detected IP, forever | XDP blocklist map; verified + connection-bound evidence only; TTL; evidence; undo; gateway/DNS protected |
| Detection | Per-IP counters, User-Agent checks | Flow-state-aware first-packet rule, hour-long slow ledger, fragment rebuild, recon paths and sweep rate |
| Enrichment | ipinfo.io per attacker | Offline GeoIP, passive TTL hint, decaying score with identity kept separate |
| Logs | Plain files + SQLite | Hash-chained SQLite + files, verifiable, hardened paths |
| Operator interface | CLI shells out to `portwall block-ip` as root | Unprivileged CLI over a peer-credential socket, fixed command table |
| Alerts | Root process sets DISPLAY and runs notify-send | User service, read-only, rate-limited, safe text |
| Install | README steps: root pip, build and `insmod` the module, edit the interface into the code | One command: checks the machine first, installs per distro, writes a validated config for the host, proves the service answers; uninstaller ([ADR-0025](adr/0025-one-command-installer.md)) |
| Testing | Nmap and hping3 by hand, "some false positives" | 85-scenario scored matrix, 0 false positives, 515 automated tests |

The full table, with reasons and ADR links, is in [ARCHITECTURE.md](../ARCHITECTURE.md#changes-from-v1-interview-material).

## Numbers to remember

- 85 scored lab scenarios, 69 of them attacks; the latest full run
  (with UDP) passed 85/85. The first full run, before UDP, passed 70/71:
  the miss was flaw 4 above, which was fixed and passed on re-run.
- 0 false positives in 12 benign scenarios: browsing, a 35-page visit, 300
  health checks, a few ports, DNS, retries, the host's own internet use,
  and UDP services, DNS bursts, mDNS and broadcast traffic.
- Time to first alert:
  - 0.2 s median (harness resolution is 0.1 s);
  - 4.5 s at T2;
  - 55 s with a 5 s scan delay;
  - 77 s with a 7 s delay (caught by the slow ledger);
  - 135 s at T1.
- 0 ring-buffer drops over 106k packets of lab traffic. 0.1-0.2 % CPU, 35 MB RSS.
- Privileges: 3 capabilities for under 1 s at start-up (0.8-0.9 s
  measured), then 0. `systemd-analyze
  security` 1.3 (1.8 before the network lockdown).
- 515 tests (35 kernel), 25 ADRs, about 6.7k lines of Python and 1.5k of C,
  written with an AI pair-programmer.

## Known limits (say them before you're asked)

- TCP and UDP only. SCTP, IP-protocol and ICMP scans are not detected,
  and the matrix lists them as gaps. UDP scans alert but never block
  (a UDP source can't be proven).
- Host-based: it protects one machine, not a network.
- Port scans alone never cause a block, even from a verified address.
  A scanner that never completes a handshake is alerted on, never
  blocked. That's the cost of never blocking a forged address.
- CAP_NET_ADMIN is held for under a second at start-up.
- Blocks don't survive a restart (fail open).

The [threat model](THREAT-MODEL.md) has the full list. Deeper Q&A
practice is in the project's study guide.
