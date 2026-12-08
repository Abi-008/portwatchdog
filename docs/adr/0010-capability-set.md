# ADR-0010: The sensor runs with CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON, not root

- Status: accepted (2026-12-08)
- Replaces in v1: running the sniffer, CLI and module loader as root
- Corrects: earlier notes that said CAP_NET_RAW

## Context

Linux splits root's powers into capabilities. A process can hold only the
ones it needs, so a bug in it can do only what those allow. Which ones we need
follows from what the sensor actually does in the kernel (since Linux 5.8):

| Action | Kernel check | Capability |
|---|---|---|
| Create BPF maps, load BPF programs | `bpf()` syscall | `CAP_BPF` |
| Load an XDP program and attach it to a NIC | networking program types + netlink link change | `CAP_NET_ADMIN` (with `CAP_BPF`) |
| Attach to the `sock:inet_sock_set_state` tracepoint (ADR-0009) | tracing program types + `perf_event_open()` | `CAP_PERFMON` (with `CAP_BPF`) |
| Open a raw/AF_PACKET socket (Scapy-style capture) | `socket(AF_PACKET, ...)` | `CAP_NET_RAW` — **not used** |

v2 never opens a raw socket: XDP sees packets in the driver and hands events
over a ring buffer. So `CAP_NET_RAW`, which v1-style capture needs, is dropped.

## Decision

The systemd unit grants exactly `CAP_BPF CAP_NET_ADMIN CAP_PERFMON` as
`AmbientCapabilities` with a matching `CapabilityBoundingSet`, to a dedicated
unprivileged user, with `NoNewPrivileges=yes`. During development the same set
goes on the loader via `setcap` (docs/SETUP.md, "Running without root").

## Consequences

- Needs kernel >= 5.8 (checked by `make verify`).
- `CAP_NET_ADMIN` is still broad (it can change routes and firewall rules); it
  is the residual risk, documented in the threat model.
- The test harness on Kali still uses raw sockets (nmap, hping3, Scapy) and
  runs with sudo there; that is the attacker, not the sensor.
