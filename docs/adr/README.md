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

Decided in Phase 1 chats, to be committed with the Phase 1 code: 0006 config
errors fail closed, 0007 direction-free flow key, 0008 bounded flow tiers,
0009 verification via kernel TCP state.
