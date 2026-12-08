# ADR-0002: eBPF/XDP instead of an out-of-tree kernel module

- Status: accepted (2026-09-27)
- Replaces in v1: `portwall.c` (miscdevice `/dev/portwall` + Netfilter `NF_INET_PRE_ROUTING` hook)
- Divergence from the project roadmap: Phase 9 is now "XDP enforcement", not `portwall.c`.

## Context

v1's firewall was a loadable kernel module. It parsed rule strings written to
`/dev/portwall` by a root CLI and dropped packets in a Netfilter pre-routing
hook. Three problems:

1. **Safety.** A bug in a kernel module (bad pointer, unchecked string parse of
   user input) crashes or compromises the whole kernel. Nothing checks module
   code before it runs.
2. **Privilege.** Loading a module needs `CAP_SYS_MODULE`, which is effectively
   full root: a module can do anything.
3. **Position.** Netfilter runs after the kernel has allocated an `sk_buff` for
   the packet, so every dropped packet has already cost an allocation.

eBPF lets us load small programs into the kernel that the **verifier** proves
safe first: every memory access bounds-checked, every loop bounded, only
approved helper functions callable. An unsafe program is rejected at load time,
it never runs. XDP (eXpress Data Path) is the earliest eBPF hook: it runs in the
NIC driver on the raw receive buffer, before any `sk_buff` exists, and returns
`XDP_PASS`, `XDP_DROP` or `XDP_TX`.

## Decision

The kernel side is an XDP program written in restricted C, compiled with clang
to BPF bytecode, built CO-RE (compile once, run everywhere) against the
kernel's BTF. Blocklists and counters live in BPF maps that Python reads and
writes (ADR-0004). Loading needs `CAP_BPF` + `CAP_NET_ADMIN`, not root.

## Consequences

- Needs kernel >= 5.8 (CAP_BPF, ring buffer), BTF, and clang/libbpf/bpftool:
  `make verify` checks all of these.
- Native XDP needs driver support. VMware's default `e1000` has none, so the lab
  NIC is `vmxnet3` (native XDP since Linux 6.6). Otherwise we run generic XDP.
- XDP sees ingress only; we don't need egress filtering for this project.
- BPF C is licensed "Dual MIT/GPL" so the kernel lets it call GPL-only helpers.

## Alternatives rejected

- **Keep `portwall.c`.** Unverified kernel code + root, see above.
- **nftables rules from Python.** Safe and simple, but no per-packet fast path
  for detection, and it is "call a firewall", not a design to defend.
- **tc (traffic control) eBPF.** Later hook, needed for egress; not needed here.
