# PortWatchdog

eBPF/XDP reconnaissance detector with verification-gated blocking.

PortWatchdog watches the host it runs on for port scans and probing. The kernel
side (XDP) drops already-blocked sources at the NIC driver and reports what it
sees; the Python side tracks per-flow TCP state, detects scans, and only
hard-blocks a source that has proven its address is real by completing a TCP
handshake. Every block expires and records its evidence.

Status: **Phase 0** (repo, tooling, environment check). Not functional yet.

- Design and decisions: [ARCHITECTURE.md](ARCHITECTURE.md), [docs/adr/](docs/adr/README.md)
- Setting up the lab and every command: [docs/SETUP.md](docs/SETUP.md)

```bash
make install                 # .venv + editable install + test tools
make test                    # run the tests
make verify IFACE=<card>     # can this machine build and run the XDP side?
```

A solo rebuild of a 2025 team capstone; see ARCHITECTURE.md for what changed and why.
