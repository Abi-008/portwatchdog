# PortWatchdog v2

**An eBPF/XDP reconnaissance detector that never blocks an address it hasn't proven is real.**

PortWatchdog watches the Linux host it runs on for port scans and probing:
- TCP scans of every flag type, at every speed;
- UDP scans (`nmap -sU`), fast and slow, without mistaking the answers to
  its own DNS lookups for probes;
- fragmentation tricks;
- DNS zone-transfer attempts;
- web scanners such as Nikto and dirb.

It alerts within about 0.1 seconds. It can also block, but only sources
that both did something high-risk *inside a real TCP connection* and
proved their address by completing the handshake. A forged packet can
make it raise an alert, never block someone.

It is a solo, from-scratch rebuild of a 2025 four-person capstone (v1).
The v1 auto-blocked any detected address from a root kernel module, so a
spoofed scan could make it block the defender's own gateway. The v2 design
is about closing that hole without losing detection.

| | |
|---|---|
| Detection | 6 TCP scan types × Nmap T1-T5, UDP scans T1-T5, decoys, fragments, padding, bad checksums, DNS AXFR/ANY/version, HTTP scanner UA, recon paths, directory sweeps, spoofed client headers |
| Lab results | 85 scored scenarios, 69 of them attacks; the latest full run (with UDP) passed **85/85** with **0 false positives** in 12 benign traffic scenarios ([results](notes/harness/results-full-udp.md)). The first full run, before UDP, passed 70 of 71; the one miss was a real bug (a reused source port hid a request), fixed since ([results](notes/harness/results.md)) |
| Speed | Median 0.1 s to first alert. `-T1` "sneaky" scans are caught in 135 s by a separate hour-long ledger |
| Cost | 0.1-0.2 % CPU, 35 MB RSS, **0 dropped events** over 106k packets of lab traffic |
| Privilege | Runs as user `pwdog`. After start-up **no process holds any capability**, and the service has **no network access** at all (v1: root + kernel module) |
| Tests | 487 tests, including 35 that load the real XDP program into network namespaces |
| Decisions | 24 ADRs, each with the alternatives rejected ([docs/adr](docs/adr/README.md)) |

## How it works

```mermaid
flowchart LR
    A[Attacker / clients] -->|packets| NIC
    subgraph Kernel
        NIC --> XDP["XDP program<br/>parse, blocklist check,<br/>report"]
        XDP -->|XDP_DROP| X((dropped))
        XDP -->|XDP_PASS| Stack[TCP/IP stack]
        Stack --> TP["tracepoint<br/>inet_sock_set_state"]
        Stack -->|"our UDP, ICMP<br/>port unreachable"| TCX["TCX egress<br/>(ADR-0024)"]
        TCX --> UO[(udp_out map)] --> XDP
        BL[(blocklist map<br/>address → expiry)] --> XDP
    end
    XDP -->|events| RB[(ring buffer)]
    TP -->|"handshake completed<br/>(kernel's word)"| RB
    TCX -->|"port probed + closed"| RB
    subgraph Userspace["Userspace (unprivileged)"]
        RB --> Loader["pwdog-loader (C)<br/>zero capabilities<br/>after attach"]
        Loader -->|JSON lines| Sensor
        subgraph Sensor["sensor (Python)"]
            FT[flow table] --> Det["detectors<br/>signature · slow · fragment · app · udp"]
            Det --> Prof["profiler<br/>threat score + identity"]
            Prof --> Gate{gate}
        end
        Gate -->|"block ip ttl"| Loader
        Sensor --> Log[("logs.db<br/>hash-chained")]
        Log --> Notif[desktop notifier]
        CLI[pwdog CLI] <-->|"Unix socket<br/>SO_PEERCRED"| Sensor
    end
    Loader -->|map update| BL
```

1. **XDP fast path.** An XDP program runs in the network driver before the
   kernel allocates anything for the packet. It parses each packet with
   verifier-checked bounds, drops sources on the blocklist, and reports
   the rest:
   - TCP headers;
   - fragments;
   - the first 2 payload segments of DNS/HTTP flows.

   It sends these to userspace through a ring buffer and never copies
   whole packets.
2. **Proof of identity from the kernel.** A tracepoint on the kernel's own
   TCP state machine reports every handshake that really completed. A
   source address is "verified" only on the kernel's word, never on
   packets the sensor saw: a final ACK can be forged blind.
3. **Detectors** judge only the first packet of flows that a remote
   started and that weren't verified:
   - a 60-second rate detector and an hour-long slow-scan ledger;
   - a fragment analyser that rebuilds the TCP header a scanner tried to
     hide;
   - strict hand-written DNS and HTTP parsers.
4. **The gate** decides blocks. A block needs all of these:
   - mode `enforce`;
   - a high *connection score*, built only from alerts on payloads inside
     kernel-verified connections;
   - a verified identity;
   - not protected: the allowlist, this host's addresses on the watched
     interface, the default gateway, the DNS servers, and addresses that
     aren't a single host (loopback, multicast, broadcast, reserved) are
     never blocked;
   - a closed circuit breaker.

   Blocks expire: 10 minutes at first, doubling per repeat, at most a
   day. Every block carries its evidence, and `pwdog unblock` undoes it.

The full design, with one record per module, is in [ARCHITECTURE.md](ARCHITECTURE.md).

## Why a forged packet can't get anyone blocked

```mermaid
flowchart TD
    E[alert] --> M{mode enforce?}
    M -->|no| W["log would_block<br/>(dry run)"]
    M -->|yes| C{"connection score ≥ 70?<br/>only alerts from payloads<br/>inside verified connections"}
    C -->|no| N[alert only]
    C -->|yes| I{"identity verified?<br/>kernel saw the handshake"}
    I -->|no| N
    I -->|yes| P{"protected?<br/>allowlist · this host ·<br/>gateway · DNS · non-unicast"}
    P -->|yes| R[block_refused, logged]
    P -->|no| B{"circuit breaker<br/>under 20 blocks/min?"}
    B -->|no| PA["pause automation 10 min<br/>(degrade to alerting)"]
    B -->|yes| BL["XDP block with TTL<br/>+ evidence record"]
```

Port scans alert and raise reputation, but they never trigger a block by
themselves: their packets carry no proof of who sent them. Testing found
this rule the hard way. The first version blocked "verified and high
risk", and forged scans plus the victim's next ordinary connection got the
victim blocked ([ADR-0020](docs/adr/0020-enforcement-gate.md), amendment).

## Privilege, from start to steady state

```mermaid
sequenceDiagram
    participant S as systemd
    participant P as sensor (user pwdog)
    participant L as pwdog-loader
    participant K as kernel
    S->>P: start with ambient CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON<br/>NoNewPrivileges, strict sandbox
    P->>L: exec (inherits the 3 caps, not a gain, so NNP allows it)
    L->>K: load + attach XDP and tracepoint
    L->>L: drop ALL capabilities, set no_new_privs
    L-->>P: ready
    P->>P: drop ALL capabilities (before any thread starts)
    Note over P,L: steady state: zero capabilities in every process.<br/>Programs keep running through their file descriptors.
```

## Quick start (lab)

PortWatchdog targets Ubuntu 24.04 (kernel ≥ 6.6, BTF) with a second VM as
the attacker. [docs/SETUP.md](docs/SETUP.md) is the full, step-by-step
setup: VMware network, toolchain, every command, what you should see, and
fixes.

```bash
make install            # .venv, editable install, test tools
make verify             # kernel, BTF, NIC driver, BPF toolchain: can this machine run it?
make bpf                # build the XDP program and its loader
make test               # unit tests
sudo make test-bpf      # kernel tests: the real XDP program in network namespaces
make install-service    # run as a hardened systemd service (asks for sudo once)

pwdog status            # what the sensor is doing
pwdog top               # highest-risk sources right now
pwdog logs stats        # event counts by type and severity
pwdog logs verify       # recompute the hash chain: was anything edited?
pwdog blocks            # active blocks (enforce mode)
```

Then, from the attacker VM:

    sudo python3 scripts/harness.py run --target 10.10.10.10 --suite all

and on the sensor run `make score-service` for the scored table.

## Repository

| Path | What |
|---|---|
| `bpf/` | XDP + tracepoint program (CO-RE), and the capability-dropping loader (C) |
| `src/pwdog/` | Sensor, detectors, flow table, profiler, gate, logger, control socket, notifier, CLI |
| `systemd/` | Hardened system unit, notifier user unit |
| `scripts/` | Environment check, scan harness and test matrix, lab helpers |
| `tests/` | Unit tests and kernel integration tests |
| `docs/` | [SETUP](docs/SETUP.md), [threat model](docs/THREAT-MODEL.md), [ADRs](docs/adr/README.md), [project write-up](docs/WRITEUP.md) |
| `notes/harness/` | Scored lab runs |

## Limits, stated plainly

- **TCP and UDP only.** SCTP, IP-protocol and ICMP scans are not
  detected. The test matrix lists them as gaps instead of leaving them out.
  UDP scans (ADR-0024) raise alerts, never blocks.
- **Host-based.** It protects the machine it runs on, not a network.
- **Port scans alone never cause a block**, even from a verified
  address: only recon sent inside real connections does. A scanner that
  never completes a handshake is alerted on, never blocked. That is the
  price of never blocking a forged address.
- **`CAP_NET_ADMIN` is broad**, but the service holds it only at start-up:
  under a second (0.8-0.9 s measured from the journal). See the [threat model](docs/THREAT-MODEL.md).
- Blocks and offence history do not survive a restart. That is fail-open
  by design.

## License

MIT. See [LICENSE](LICENSE).
