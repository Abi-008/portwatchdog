# ADR-0025: One installer for every machine, which checks before it changes anything and configures itself for the host

- Status: accepted (2026-12-10)
- Replaces in v1: v1 had no installer. Its README told the user to install
  Python packages as root, build `portwall.ko` against the running kernel's
  headers, `insmod` it, and edit the interface name into the source. v2
  until now had `make install-service`, written for the lab VM only.

## Context

After Phase 12 PortWatchdog worked on pwdog-dev, a machine set up by hand
over two days. A stranger on a fresh machine would hit, in order:

1. no idea whether their machine can run it at all (kernel version, BTF,
   systemd, CPU) until a build or load fails with a verifier message;
2. a toolchain spread over five packages whose names differ per distro
   (Ubuntu ships `bpftool` inside `linux-tools-$(uname -r)`, Debian and
   Fedora as `bpftool`, Arch as `bpf`), and Ubuntu's `bpftool` wrapper fails
   outright after a kernel update until the matching package is installed;
3. `make install-service` assumed a `.venv` already made by `make install`;
4. `config/config.json` is the lab's: interface `ens160`, allowlist
   `10.10.10.1`. On any other machine the sensor would refuse to start
   (no such card) or watch the wrong one;
5. nothing to undo an install.

## Decision

- **One script, `scripts/install.sh`** (`make setup`), in eight steps:
  machine check → packages → toolchain check → build → GeoIP → config →
  system install → start and prove. `make install-service` (the lab) now
  calls the same script with `--skip-deps --config config/config.json`, so
  the lab and everyone else can't drift apart.
- **Check first, change nothing until it passes.** What no package can fix
  (CPU, kernel < 5.8, no BTF, no systemd, lockdown=confidentiality, a card
  that doesn't exist) stops the install before the first package. `--check`
  runs only the checks, without sudo. A kernel between 5.8 and 6.6 is a
  warning: TCP detection works, UDP detection stays off (no TCX).
- **Distro by `/etc/os-release`, read as text, never `source`d** (sourcing
  runs whatever the file contains). `ID`, then `ID_LIKE`, picks the family:
  apt, dnf, pacman, zypper; unknown distros are told which packages to get
  and to re-run with `--skip-deps`. Versions are not gated by distro
  release number but by the facts that matter: Python >= 3.12, libbpf >=
  1.3 (TCX attach), clang >= 14, a `bpftool` that runs (the first that runs,
  including `/usr/lib/linux-tools*/bpftool`, so a kernel update doesn't
  break it).
- **Build as the user, install as root.** Root touches only system paths.
  Run with `sudo`, the script re-runs itself as `$SUDO_USER` so the clone
  never fills with root-owned files. Run as root (a VPS), it works too.
- **Config generated for this host**, from `config/config.json` with only
  three things replaced: `interface` = the card the kernel would route
  1.1.1.1 through (`ip route get`, which sends nothing); `allowlist` = that
  card's IPv4 and IPv6 gateways and the DNS servers, minus loopback stub
  resolvers; `mode` = `alert_only` unless `--mode enforce`. The result is
  validated with the sensor's own loader before it is installed. **An
  existing `/etc/portwatchdog/config.json` is never overwritten** unless
  `--reconfigure`, which keeps a dated backup.
- **Prove it, don't just start it.** After `systemctl restart` the script
  waits for the control socket to answer `status` and prints it (interface,
  native/generic XDP, sandbox). If it doesn't come up, the last 30 journal
  lines are printed and the install fails.
- **GeoIP optional and explicit.** Downloaded as the user (DB-IP Lite, CC
  BY 4.0, HTTPS only); a failed download is a warning, `make install-geoip`
  adds it later. No address is ever looked up online (ADR-0017).
- **Uninstall.** `pwdog-uninstall` (installed to `/usr/local/sbin`) removes
  the service, binaries and venv, and keeps config, logs (evidence) and the
  pwdog user; `--purge` removes those too; `--dry-run` lists without
  touching. It checks that no XDP program is left on the card.

## Alternatives rejected

- **A .deb / .rpm package.** Native packaging is the professional end
  state, but needs one recipe per distro and a build per kernel ABI for the
  BPF object's generated header; the script covers every distro family now
  and records exactly what a package would have to do.
- **`curl … | sudo bash`.** Runs code nobody read, as root. The documented
  path is `git clone`, read the script if you like, run it as yourself.
- **Allowlisting the whole local network.** Hides a compromised neighbour,
  the most common real attacker on a LAN. Only gateway and DNS are
  allowlisted; they are also protected from blocks at run time (ADR-0020).
- **Overwriting the config on every install.** It would silently undo an
  operator's tuning and allowlist: the same bug Phase 10 fixed.

## Consequences

- Fresh Ubuntu 24.04 to a running, proven sensor is one command, tested end
  to end in fresh systemd containers as a normal user, with `sudo`, and as
  root; an `nmap -sS` from a second container was detected.
- Debian, Fedora, Arch and openSUSE paths are covered by tests of the
  decisions (package lists, distro detection) but were not run end to end:
  their package mirrors were not reachable from the build environment.
- The installer is ~600 lines of Bash; its pure decisions are exposed as
  `--print-*` modes so tests can pin them without root.
