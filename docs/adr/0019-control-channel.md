# ADR-0019: The CLI talks to the running sensor over a Unix socket, authorised by kernel peer credentials, with a fixed JSON command table

- Status: accepted (2026-12-09)
- Replaces in v1: `portwatchdog_interface` (socket/IPC between engine and CLI) and the CLI's `subprocess.run(["portwall", "block-ip", ip])` path

## Context

An operator needs to ask the running sensor what it is doing (status, top
attackers, one source's profile) and to change it (reload config now; block
and unblock from Phase 9) without restarting it. v1 had an IPC layer, but its
command path ended in a root subprocess writing a rule string to
`/dev/portwall`. That shape has three classic failure modes: anyone who can
reach the socket can drive the engine, string-built commands invite
injection, and a slow client can stall the engine that holds all the state.

## Decision

- **Unix stream socket**, never TCP (`control.socket`, default
  `run/pwdog.sock`). Created with umask 0117 so it is 0660 from the first
  instant, in a 0750 directory we own; a directory others can write, a
  non-socket at the path, or another sensor already answering refuses
  start-up (fail closed, like the log). A stale socket left by a crash is
  detected by a failed connect and replaced. Removed at shutdown.
- **Two gates.** File permissions first. Then `SO_PEERCRED`: the kernel
  records the connecting process's pid/uid/gid at `connect()`; the client
  can't forge it. Root, the sensor's own uid and `admin_uids` are admin;
  `read_uids` may only read; anyone else gets "not authorised", and the
  attempt is logged as `control_refused` (denied admin commands as
  `control_denied`).
- **Protocol.** One JSON object per line, at most 4096 bytes:
  `{"v": 1, "cmd": ..., "args": {...}}`. Unknown fields, commands or
  arguments are rejected; every argument has a validator (`ip` is parsed as
  an address, `n` is 1-100). Replies: `{"ok": true, "data": ...}` or
  `{"ok": false, "error": ...}`. No shell anywhere, no string becomes a
  command line. Commands: `ping`, `status`, `top`, `profile` (read),
  `reload` (admin); Phase 9 adds `block`, `unblock`, `blocks` (admin).
- **One thread owns the state.** A server thread accepts, checks
  credentials and parses; the sensor's main loop executes queued requests
  between events (at most 0.5 s later) and hands back the answer. Limits:
  16 clients, 64 requests per connection, 10 s idle timeout, 4 KiB
  requests, 1 MiB replies, 64 queued requests, 5 s answer timeout.
- **Reload** (`reload` or `SIGHUP`) re-reads and fully validates the file;
  on any error the old config stays (ADR-0006). Live: `allowlist`, `mode`,
  `log_level`. Every other changed section is reported as `restart_needed`
  rather than half-applied, because it sizes tables or attaches programs.
  Each reload is logged as `config_reload` with who asked.
- **CLI** `python -m pwdog.ctl` (`make status`): human output or `--json`;
  exit 2 when no sensor is running.

## Consequences

- Nothing off the host can reach the control path; on the host, only the
  listed users, as the kernel identifies them.
- The protocol is a small, typed surface: easy to test exhaustively and to
  extend for Phase 9 without new attack surface.
- Requests wait for the main loop, so a reply can take up to half a second
  on an idle sensor.
- Running as a service (Phase 10) moves the socket to `/run/portwatchdog/`
  and the admin set to a group; the mechanism stays the same.
