# ADR-0021: The sensor runs as a hardened systemd service as user `pwdog`; capabilities reach the loader as ambient caps and are then dropped by everyone; one `pwdog` CLI with no privilege of its own

- Status: accepted (2026-12-09)
- Replaces in v1: `src/pwdog-svc/portwatchdog.service` (root), the `portwatchdog` exec-manager CLI
- Implements: ADR-0010 (three capabilities), ADR-0011 (loader drops after attach), ADR-0019 (control socket)
- Resolves: the open item from Phase 1: ADR-0010 promised `NoNewPrivileges=yes`, but the loader got its capabilities from `setcap`, and under no_new_privs the kernel does not grant file capabilities on exec

## Context

Until Phase 10 the sensor ran by hand (`make run`): an unprivileged Python
process started a loader that had `cap_bpf,cap_net_admin,cap_perfmon=ep`
as file capabilities. A service must start at boot, restart on failure and
run in a sandbox. systemd's strongest single setting is
`NoNewPrivileges=yes`, which sets no_new_privs: from then on no execve can
gain privilege. File capabilities are a privilege gain, so the loader would
start powerless and XDP would never attach. The lab and a kernel test
(`test_without_ambient_caps_no_new_privs_keeps_the_loader_powerless`) show
exactly that: libbpf gets `EPERM` loading even a trivial program.

Options:

1. Drop `NoNewPrivileges`. Rejected: it is the setting that stops a
   compromised process from gaining root through any setuid binary.
2. Make the C loader the unit's main process and have it start Python after
   attaching. Works, but moves process management, signal handling and
   restarts into C, and changes the loader's audited 3-command protocol.
3. Give the sensor the three capabilities as **ambient** capabilities
   (`AmbientCapabilities=`), let it hand them to the loader, then drop them.

## Decision

Option 3.

- `systemd/pwdog.service` runs `/opt/pwdog/venv/bin/python -m pwdog.sensor`
  as the system user `pwdog`, with `CapabilityBoundingSet` and
  `AmbientCapabilities` both exactly `CAP_BPF CAP_NET_ADMIN CAP_PERFMON`,
  and `NoNewPrivileges=yes`.
- The loader inherits them. It has file capabilities too (for manual runs),
  and no_new_privs still lets it run with them, because the kernel only
  refuses a *gain*. A capability the parent already holds in its permitted
  set is not a gain. (The kernel's check in `cap_bprm_creds_from_file`
  intersects the new permitted set with the old one under no_new_privs.)
- The loader attaches, then drops every capability (ADR-0011), as before.
- The sensor then calls `privdrop.drop_all()`: it clears the ambient set,
  `capset`s permitted, effective and inheritable to zero, and sets
  no_new_privs. It then re-reads `/proc/self/status` to prove nothing is
  left. If anything is left, the sensor refuses to run.
- Capabilities are **per thread** on Linux, and `capset` changes only the
  calling thread. So the control socket is bound before the loader starts
  (to claim it, ADR-0019 lab fix), but its server thread starts only after
  the drop. `drop_all()` refuses to run if a second thread exists, instead
  of leaving one thread privileged.
- After start-up no process of the service holds any capability. The XDP
  program, tracepoint and maps keep working through file descriptors the
  loader already holds.

Sandbox: `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, `ProtectKernelTunables/Modules/Logs`,
`ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
`ProtectProc=invisible`, `RestrictNamespaces`, `RestrictSUIDSGID`,
`LockPersonality` and `MemoryDenyWriteExecute`. Address families are
limited to AF_UNIX, AF_NETLINK, AF_INET and AF_INET6, and
`SystemCallFilter=@system-service bpf` returns EPERM for anything else.
Writable paths are only the three directories systemd makes for the user:
`/var/log/pwdog`, `/run/pwdog` and `/var/lib/pwdog`, all 0750 with
`UMask=0027`.

Files and permissions (`make install-service`):

| What | Where | Owner, mode | Why |
|---|---|---|---|
| Code | `/opt/pwdog/venv` | root, 0755 | The service can run its code but not change it |
| Loader | `/usr/local/libexec/pwdog/pwdog-loader` | root:pwdog 0750 + 3 file caps | Only root, the service and the `pwdog` group can run it |
| Config | `/etc/portwatchdog/config.json` | root:pwdog 0640 | v1's path; the service reads it but can't rewrite its own policy |
| Logs, profiles | `/var/log/pwdog` | pwdog, 0750, files 0640 | Group members can read them; nobody else can |
| Control socket | `/run/pwdog/pwdog.sock` | pwdog, dir 0750, socket 0660 | Group members can connect; SO_PEERCRED still decides admin vs read |
| GeoIP | `/usr/local/share/pwdog/geoip` | root:pwdog 0640 | Read-only data |

The operator is added to the `pwdog` group and to `control.admin_uids`.

**CLI.** `pwdog` (`src/pwdog/cli.py`, linked to `/usr/local/bin/pwdog`) is
one command over the existing tools: the control commands (`status`, `top`,
`profile`, `blocks`, `block`, `unblock`, `reload`, `resume`), `logs`,
`profiles`, `notify` and `run`. It needs no privilege and never runs
another program. Operator commands are JSON over the socket. Logs and
profiles are opened read-only. Config resolution order is `--config`, then
`$PWDOG_CONFIG`, then `/etc/portwatchdog/config.json` if installed, then
`./config/config.json`.

## Consequences

- The open item from Phase 1 is closed, and ADR-0010's unit description
  is now true.
- v1 ran the engine and its kernel module path as root. v2's service runs
  as a dedicated user and holds three capabilities for about a second at
  start-up, then none.
- Running by hand (`make run`) still works unchanged: no ambient
  capabilities there, so the sensor has nothing to drop.
- `make run` and the service can't both attach to the same interface. Stop
  the service first (`sudo systemctl stop pwdog`).
- New members of the `pwdog` group must log in again before the group
  applies (`sudo pwdog status` works meanwhile; root is always admin).
- `MemoryDenyWriteExecute` and the syscall filter are verified in the lab
  on Ubuntu 24.04. If a future Python or libbpf needs W+X memory or a new
  syscall, the unit fails at start, not silently.
