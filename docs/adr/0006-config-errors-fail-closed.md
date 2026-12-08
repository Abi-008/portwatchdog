# ADR-0006: Configuration errors fail closed

- Status: accepted (2026-10-24)
- Replaces in v1: `ConfigManager` falling back to `DEFAULT_CONFIG` on a missing or invalid file

## Context

v1 printed a warning and ran on built-in defaults when `config.json` was
missing or invalid, and then **wrote those defaults over the admin's file**.
For a detector that can block traffic, defaults are not neutral: they have an
empty allowlist, so one stray comma in the file could make the gateway blockable,
and the admin's real settings were destroyed.

## Decision

- **Startup:** any problem stops the sensor. The error lists every problem at
  once (not just the first), so one edit fixes them all.
- **Live reload:** a bad file is rejected, the last good snapshot stays in
  force, and the problems are returned for logging.
- **Strict parsing:** unknown keys (typos), duplicate keys, NaN/Infinity,
  booleans where integers belong, world-writable or non-regular files, and
  files over 1 MiB are all errors. Checks run on the open file descriptor to
  avoid a check-then-read race.
- Config snapshots are immutable; callers hold one snapshot per unit of work.

## Consequences

A broken config is loud and immediate instead of silently changing behavior.
The tradeoff: a typo at boot means no detection until fixed. That is the right
way round for a component that can block traffic.
