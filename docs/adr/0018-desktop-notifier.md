# ADR-0018: The desktop notifier runs as the desktop user, follows the log database read-only, and rate-limits what it shows

- Status: accepted (2026-12-09)
- Replaces in v1: `notifier.py` (`send_dunst_notification()` inside the root engine: find the GUI user, set `DISPLAY`/`XDG_RUNTIME_DIR`, run `notify-send` as them, `paplay alert.wav`)

## Context

A sensor nobody looks at is a log file. The desktop pop-up is how a person
at pwdog-dev learns about an attack while it happens. v1 did this from
inside the root-owned engine: it guessed the active GUI user, rebuilt that
user's session environment by hand, and ran `notify-send` as them, once per
alert. Three problems:

1. **A privileged process reaching into a user session.** Root guessing
   which session is "active" and impersonating it is fragile (multi-seat,
   Wayland, no-one logged in) and is exactly the privilege the rest of v2
   removes (ADR-0010/0011).
2. **Coupling.** The engine waited on a desktop helper for every alert; a
   stuck session could slow detection.
3. **Storms and injection.** One pop-up per alert means a scan of 1000
   sources is 1000 pop-ups, which buries the one that matters. And
   notification servers render a markup subset (`<b>`, `<a href>`), so
   attacker text (HTTP paths, User-Agents) placed in a pop-up could forge
   content or links.

## Decision

- **Separate process, run as the desktop user** (`python -m pwdog.notifier`,
  `make notify`), started with the session as a systemd *user* service
  (`make install-notifier`, no sudo). It inherits the session's D-Bus
  address: nothing guessed, nothing impersonated, no privilege.
- **Reads, never talks to, the sensor.** It follows `logs.db` read-only
  (SQLite `mode=ro`), polling for rows newer than the newest at start-up (no
  history replay unless `--from-start`). The sensor is unchanged and
  doesn't know the notifier exists.
- **What pops up:** alerts at or above `min_severity` (default medium) and
  reputation rises (ADR-0017). Per source, one alert pop-up per
  `source_cooldown` (60 s); alerts held back meanwhile are summed up in one
  "still scanning" pop-up when it ends. Globally, at most `max_per_minute`
  (6), then one "N alerts not shown" pop-up per minute. A rise to **high**
  reputation bypasses both limits, and the first high-severity alert of each
  type from a source bypasses the per-source cooldown (still under the
  global cap); a summary holding back a high-severity alert is critical. High severity is `critical` urgency with a
  sound (`paplay`, or `pw-play` on PipeWire desktops such as Ubuntu 24.04, which
  may not ship `paplay`; the freedesktop warning sound; at most 2 at once).
- **Text from validated fields only:** alert type through a fixed name table
  (unknown types reduced to `[a-z0-9_]`), the source address re-parsed,
  integers, severity, score, identity. Never `reason`, paths, User-Agents or
  DNS names. Everything is also HTML-escaped and length-capped.
- **`notify-send` with an argv list**, `--` before the text, 5 s timeout.
  Failures are counted and reported once; the notifier keeps running.
- **Graceful fallback:** no session bus or no `notify-send` means one warning
  and pop-ups printed as JSON lines on stdout.
- **Sandboxed unit:** `NoNewPrivileges`, `RestrictAddressFamilies=AF_UNIX`
  (it needs no network), `LockPersonality`, `RestrictRealtime`.

## Consequences

- Alerts reach the desktop about a second late (log flush + poll), which is
  fine for a human.
- The notifier must be able to read `logs/` (same user in the lab; a shared
  group once the sensor is a system service in Phase 10).
- Works the same on X11 and Wayland: it uses the session bus, not `DISPLAY`.
- No pop-ups when nobody is logged in; the logs still have everything.

## Review decision (2026-12-09)

The lab run showed a spoofed `X-Forwarded-For` (high) folded into a
normal-urgency "still scanning" summary because the source had popped up
less than 60 s earlier. A new *kind* of serious attack is news even from a
source already on screen, so the first high-severity alert of each type now
breaks through the cooldown, and summaries that hold a high-severity alert
are critical. Repeats of a type already shown still wait.
