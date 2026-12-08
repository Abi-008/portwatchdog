# Harness results: Phase 3 behavioral detection

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP), sensor in `alert_only` mode with the
default config. 12 scenarios: the three Phase 3 ones (`slow`, `frag`,
`overlap`) run first, because a slow scan from a source the fast detector
has already flagged is, correctly, not reported again; then the nine
Phase 2 ones. Manifest: `run.json`. Scored with
`make score`. The harness was run from pwdog-dev over SSH.

| scenario | expected | sensor raised | result |
|---|---|---|---|
| slow | slow_scan | slow_scan | PASS |
| frag | syn_scan, tiny_fragment | syn_scan, tiny_fragment | PASS |
| overlap | fragment_overlap | fragment_overlap | PASS |
| syn | syn_scan | syn_scan | PASS |
| fin | fin_scan | fin_scan | PASS |
| null | null_scan | null_scan | PASS |
| xmas | xmas_scan | xmas_scan | PASS |
| ack | ack_scan | ack_scan | PASS |
| maimon | maimon_scan | maimon_scan | PASS |
| connect | syn_scan | syn_scan | PASS |
| invalid | invalid_flags | invalid_flags | PASS |
| benign | none | none | PASS |

12/12 scenarios passed

## Observations

- **slow** (`nmap -T1`, one probe every 15 s): one `slow_scan` alert after
  8 distinct ports in 105 s, `mean_gap` 15.01 s, `gap_cv` 0.0. The gaps are
  machine-regular (coefficient of variation 0): a person clicking does not
  do that. It never got near the rate detector's 10 ports / 60 s.
- **frag** (`nmap -sS -f`, 100 ports in 8-byte fragments): `tiny_fragment`
  at 1, 2, 4, 8, 16, 32 and 64 datagrams, and the hidden scan, rebuilt from
  the fragments, raised `syn_scan` with `via_fragments: true` at 10, 20, 40
  and 80 ports. No `fragment_overlap`: see the second finding below.
- **overlap** (`scripts/frag_probe.py`, 3 datagrams): `fragment_overlap` at
  1 and 2 datagrams (alerts are raised on doubling), port 80, TTL 64.
- **benign**: 20 completed handshakes to :8080, 20 `verified` events, no alert.
- Sensor stop line: 723 flows, no flow, source or fragment evictions.

## Lab findings fixed on the way to 12/12

Run 1 scored 11/12: `overlap` raised nothing, because Kali's own conntrack
reassembled and dropped the overlapping fragments before they left
(Linux >= 4.19 discards overlaps). `frag_probe.py` now sends at layer 2.
Run 2 scored 11/12 the other way: `frag` also raised `fragment_overlap`,
because nmap reuses IP IDs across probes (289 of 6000 in a capture) and the
detector kept completed datagrams. It now retires a datagram once complete.
Details: ADR-0014, "Lab findings".
