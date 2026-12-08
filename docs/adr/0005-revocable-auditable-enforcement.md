# ADR-0005: Every block has an expiry and cites its evidence

- Status: accepted (2026-09-27)
- Replaces in v1: permanent `block-ip` rules with no record of why

## Context

Any detector produces false positives. In v1 a wrong block stayed until someone
noticed and removed it by hand, and nothing recorded which packets caused it.
An enforcement system you can't explain or undo is one nobody can trust in production.

## Decision

- Every block entry carries an **expiry** (TTL). The kernel ignores expired
  entries and the slow path removes them. Repeat offenders get longer TTLs.
- Every block decision is logged with its **evidence chain**: the detector, the
  flows and flag combinations seen, verification state, the config version,
  and the rule that fired.
- An operator can list, explain and revoke any block. Allowlisted addresses are
  checked before every block and can never be blocked.

## Consequences

- A false block fixes itself, and its cause is visible in the log.
- The audit log is the source for the README's false-positive numbers.
