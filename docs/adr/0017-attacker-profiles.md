# ADR-0017: Attacker profiles score behaviour with a decaying threat score, keep identity separate, and geolocate offline

- Status: accepted (2026-12-09)
- Replaces in v1: `attacker_profiler.py` (per-IP JSON profiles, ipinfo.io lookups for location and "OS", threat_score / reputation_level)

## Context

Detectors judge a stream of packets over seconds to an hour. Enforcement
(Phase 9) and a human reading alerts need a longer view: what has this source
done, how bad is it, and is the address even real? v1 kept a JSON profile per
IP and called ipinfo.io for each new address. Three problems:

1. **Privacy and dependence.** Every attacker address went to a third party,
   and lookups stalled whenever the network did.
2. **Quota exhaustion.** A SYN scan's source is spoofable. A scanner sending
   from thousands of fake sources made v1 spend one API call each, burning
   the token's quota and blinding enrichment for the real attacker.
3. **A score that never forgets, and one number for two questions.** v1's
   threat_score only grew, so a reassigned address stayed "high" forever, and
   it mixed "how bad" with "how sure are we it was really this address".

## Decision

- **Profile per source** (`src/pwdog/profiler.py`): first/last seen, alert
  counts per type, the newest `history` alerts, target ports, TTL and window
  samples, geo, identity. Fed every alert by the sensor, after detection.
- **Threat score 0-100, decaying.** Each alert adds its ADR-0016 severity
  weight (high 30, medium 15, low 5), doubled the first time the source shows
  that alert type, so breadth of recon counts more than repetition. The score
  halves every `half_life_hours` (24): `score(now) = score(t0) * 0.5 ** ((now
  - t0) / half_life)`. Reputation: low < 30 <= medium < 70 <= high. Each level
  change emits a `reputation` event (logged as `reputation_change`, category
  scan) both upward on an alert and downward as it decays. Downward moves
  use hysteresis: a level is lowered only when the score is 10% below the
  threshold that raised it (under 27 for medium, under 63 for high), so a
  score sitting on a threshold doesn't flap.
- **Identity is a separate field.** `unverified` until the kernel sees the
  source complete a TCP handshake (ADR-0009), then `verified`. A handshake
  before the first alert is remembered (bounded) and applied on creation.
  Phase 9 will require high reputation AND verified identity for a hard block
  (ADR-0001); one blended number could be gamed by either half.
- **Offline GeoIP** from DB-IP Lite MMDB files (country, region, city; ASN
  and organisation), read with `maxminddb`, MaxMind's own reader for the
  format. `make geoip` downloads them (CC BY 4.0, monthly, no account).
  Non-global addresses get only a `scope` (`private`, `loopback`, ...), never
  a guessed location. Database files that are world-writable or owned by
  someone else are refused. No online lookups.
- **Passive OS hint instead of "OS fingerprint".** ipinfo.io has no OS data;
  v1's field was empty or wrong. v2 estimates the initial TTL (32/64/128/255:
  smallest at or above the highest observed TTL) and hop count, and names
  raw-packet tools: TTL varying across probes (real stacks use one), or SYN
  windows of only 1024-4096 (nmap). Always labelled as a hint with a
  confidence, because TTL is attacker-chosen.
- **Bounded, flood-resistant store.** At most `max_profiles` (10000). When
  full, the profile with the lowest current score is evicted, not the
  oldest, so a flood of weak spoofed sources can't push out a real attacker.
- **Persistence.** `logs/attacker_profiles.json`, beside the logs (same
  checked 0750 directory). Saved every `save_seconds` when changed and at
  stop: temp file (`O_EXCL|O_NOFOLLOW`, 0640), fsync, atomic rename, fsync
  of the directory. Loaded with `O_NOFOLLOW` and every field type-checked;
  bad profiles are skipped, an unreadable file is moved aside as
  `.corrupt-<time>` and the sensor starts empty. A failed save is reported
  and never stops detection.
- **Read-only CLI.** `python -m pwdog.profiles list|show` (`make profiles`)
  shows scores and levels as of now, decayed since the last alert.

## Consequences

- No attacker address leaves the host; lookups are microseconds and free, so
  spoofed floods cost nothing.
- Lab addresses are RFC 1918, so the lab exercises only the `private` path;
  real locations appear on the internet-facing sensor. Unit tests build tiny
  MMDB files (`mmdb-writer`, dev only) to cover global lookups.
- Offline data ages: DB-IP Lite is city-level and refreshed monthly. Run
  `make geoip` monthly (a timer in Phase 10).
- One runtime dependency (`maxminddb`) is added; if it's missing the profiler
  runs without geo and says so once.
- JSON rewrite of the whole store costs O(profiles) every save; at 10000
  profiles that is a few MB every 10 s at most, only when something changed.
  A larger deployment would move profiles into SQLite.

## Lab findings (2026-12-09)

1. **Reputation flapped on a threshold.** Kali's first alert, `slow_scan`,
   scores 15 x 2 (first of its kind) = 30, exactly `medium_score`. On the
   next save cycle, decay had taken it to 29.9997, and the sensor logged
   `medium -> low`, "score decayed", with `threat_score` 30.0 (rounded): a
   demotion nobody could explain from the log. Any score landing on a
   threshold did the same, then was raised again by the next alert. Fix:
   the hysteresis band above; test `test_score_on_a_threshold_does_not_flap`.
   The decay-driven event also had no `wall` timestamp (only alert-driven
   events got one from the sensor); `decay()` now stamps it.
2. **GeoIP provenance named only one database.** With both DB-IP Lite files
   configured, `source` was overwritten by the ASN file, so country and
   city were credited to "DBIP-ASN-Lite". It now names both.
