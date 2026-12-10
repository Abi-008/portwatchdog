# Installing PortWatchdog

Two ways to get the same result:

- **[Option A: automatic](#option-a-automatic-one-command).** One command
  checks your machine, installs what is missing, builds, configures and
  starts PortWatchdog, then proves it is running. Use this unless you want
  to learn or control each step.
- **[Option B: do it yourself](#option-b-do-it-yourself-step-by-step).**
  The same eight steps the installer runs, typed by you, each one explained.

Both end with the same thing: a `pwdog` system service that starts at boot,
watches one network card, and the `pwdog` command to talk to it.
[Uninstalling](#uninstall) is one command either way.

## What you need

| | Needed | Why |
|---|---|---|
| Machine | A real Linux computer, a VM, or a cloud server (VPS) | The XDP program attaches to a real network card. WSL and Docker containers usually lack systemd and a real card |
| CPU | x86_64 (Intel/AMD) or aarch64 (ARM64) | The BPF program is compiled for the CPU's register layout |
| Kernel | 5.8 or newer; 6.6 or newer for UDP scan detection | 5.8: `CAP_BPF` and the BPF ring buffer. 6.6: TCX, which UDP detection uses |
| BTF | `/sys/kernel/btf/vmlinux` exists | Every stock kernel of the distros below has it |
| Init | systemd | The service, its capabilities and its sandbox are systemd features |
| Access | `sudo` (or root) | Installing packages and the service |
| Internet | During the install only | Packages, Python's build tools, the optional GeoIP file. The running service never uses the network |
| Disk | About 1.5 GB free | Mostly the compiler toolchain |

| Distro | Status |
|---|---|
| **Ubuntu 24.04 LTS** (and newer, Linux Mint 22, Pop!_OS 24.04) | Tested end to end: fresh install, sudo and root, scan detected |
| Debian 13 "trixie" | Supported, package list tested; not yet run end to end |
| Fedora 40+ | Supported, package list tested; not yet run end to end |
| Arch Linux, Manjaro | Supported, package list tested; not yet run end to end |
| openSUSE Tumbleweed | Best effort |
| Ubuntu 22.04, Debian 12, RHEL 9 | Not supported: Python older than 3.12 or libbpf older than 1.3 |

Not sure about your machine? Step 3 below (`--check`) tells you, and
changes nothing.

---

## Option A: automatic (one command)

### Step 1: open a terminal

On Ubuntu: **Ctrl+Alt+T**. On a server you are already in one (over SSH).
A terminal is where you type commands; each line below is one command:
type or paste it (paste in a terminal is **Ctrl+Shift+V**) and press Enter.

### Step 2: install git and download PortWatchdog

`git` downloads the project with its history. Pick your distro's line:

```bash
sudo apt update && sudo apt install -y git      # Ubuntu, Debian, Mint
sudo dnf install -y git                         # Fedora
sudo pacman -S --needed git                     # Arch, Manjaro
```

`sudo` runs one command as administrator; it asks for your password (the
screen shows nothing while you type it, that's normal).

```bash
git clone https://github.com/Abi-008/portwatchdog.git
cd portwatchdog
```

`git clone` makes a folder `portwatchdog` with the code; `cd` moves into
it. Every command from here on runs inside this folder.

### Step 3 (optional): check the machine

```bash
./scripts/install.sh --check
```

This only reads: CPU, kernel version, BTF, systemd, kernel lockdown,
which network card would be watched and whether its driver runs XDP
natively, and which tools are missing. Every line is `[ok]`, `[warn]`
(works, with a limit) or `[fail]`. A `[fail]` in the first part means this
machine can't run PortWatchdog; missing tools in the second part are
normal, the installer adds them.

### Step 4: install

```bash
./scripts/install.sh
```

Run it as yourself, not with `sudo` in front: it asks for your password
when it needs root, and builds everything as you so the folder stays
yours. (If you do type `sudo`, it notices and switches back to you. On a
server where you are logged in as root, plain `./scripts/install.sh` is
fine.) It takes a few minutes, mostly downloading the compiler. You'll see
eight numbered steps:

| Step | What happens |
|---|---|
| 1/8 Checking this machine | The checks from step 3. Nothing has been changed yet; a failure stops here |
| 2/8 Installing packages | The compiler (clang), BPF tools (bpftool, libbpf), Python's venv module, setcap, from your distro's own repositories |
| 3/8 Checking the toolchain | Versions that matter: libbpf >= 1.3, clang >= 14, Python >= 3.12, a bpftool that runs |
| 4/8 Building | As you, in this folder: the XDP program, its loader, and a Python wheel |
| 5/8 GeoIP databases | Downloads the free DB-IP Lite files so profiles show country and network owner. Optional: if it fails, everything else still works |
| 6/8 Configuration | Writes `/etc/portwatchdog/config.json` for this machine (see below). An existing one is kept |
| 7/8 Installing system files | The `pwdog` user, the loader with exactly three capabilities, the service's own Python, the systemd unit, the `pwdog` and `pwdog-uninstall` commands |
| 8/8 Starting the service | Starts it, waits until it answers, and prints its status |

It ends with `[ok] PortWatchdog is running` and a status block. The line
to look at is `interface <card> (native XDP)`: `native` is the fast mode,
`generic` works too, with more CPU per packet.

**What the generated config contains.** Everything is the tested default
except three things the installer works out for your machine:

- `interface`: the card your internet traffic uses (the default route).
  To watch another one: `./scripts/install.sh --interface <card>`
  (`ip -br link` lists the cards).
- `allowlist`: your gateway (router) and DNS servers. These can never be
  blocked, even in enforce mode, so a forged scan can't cut you off.
- `mode`: `alert_only`. PortWatchdog reports, it never blocks. Switch to
  `enforce` later, once you have read the alerts for a while.

### Step 5: log out and back in, once

The installer added you to the `pwdog` group, which is what lets you read
the logs and talk to the service. Linux applies a new group at login, so
log out and back in (or reboot). Until then, put `sg pwdog -c '…'` around
a command, e.g. `sg pwdog -c 'pwdog status'`.

### Step 6: use it

```bash
pwdog status          # is it running, which card, how many packets/alerts
pwdog logs tail       # the newest events
pwdog top             # the highest-risk sources right now
pwdog logs stats      # counts by event type and severity
pwdog logs verify     # check the log's hash chain: was anything edited?
pwdog help            # every command
sudo journalctl -u pwdog -f    # watch alerts arrive live (Ctrl+C stops)
```

### Step 7: see it catch a scan

From **another** machine on the same network (never scan machines you
don't own):

```bash
sudo nmap -sS -p 1-1000 <this machine's address>
```

Within about a second `pwdog logs tail` shows `syn_scan` alerts for the
scanning machine. (`ip -br addr` shows this machine's address.)

### Installer options

| Option | Does |
|---|---|
| `--check` | Machine check only; changes nothing, no sudo |
| `--interface <card>` | Watch this card instead of the default-route one |
| `--mode enforce` | Allow automatic blocks (still only of verified, high-risk sources; see the README) |
| `--reconfigure` | Write a fresh config even if one exists (the old one is kept as `config.json.bak-<date>`) |
| `--no-geoip` | Skip the GeoIP download |
| `--skip-deps` | Don't install packages (you installed them yourself) |
| `--build-only` | Check, install packages and build; stop before any system change |
| `--help` | All of the above |

`make setup` is the same as `./scripts/install.sh`; `make check` is `--check`.

### Changing settings later

```bash
sudo nano /etc/portwatchdog/config.json     # edit (Ctrl+O saves, Ctrl+X quits)
sudo systemctl reload pwdog                 # mode, allowlist, log level apply live
sudo systemctl restart pwdog                # anything else (e.g. the interface)
```

A config with a mistake is refused and the old one stays in force;
`pwdog status` or `journalctl -u pwdog -e` says what was wrong.

### Updating

```bash
cd portwatchdog
git pull
./scripts/install.sh
```

Your config is kept; the service restarts on the new code.

### GeoIP later or monthly

DB-IP publishes a new free database each month. To add or refresh it:

```bash
make install-geoip
```

The files are read locally only; no address the sensor sees is ever sent
anywhere to be looked up. License: CC BY 4.0, "IP Geolocation by DB-IP"
(https://db-ip.com).

---

## Option B: do it yourself, step by step

The commands the installer runs, in order, with the reason for each. Run
them from the `portwatchdog` folder (Option A, step 2). Where distros
differ, there's one line per distro.

### B1. Check the machine

```bash
uname -m                              # x86_64 or aarch64
uname -r                              # kernel version: 5.8 or newer (6.6+ for UDP detection)
ls -l /sys/kernel/btf/vmlinux         # must exist: the kernel's description of its own types
ps -p 1 -o comm=                      # must print: systemd
cat /sys/kernel/security/lockdown     # must NOT show [confidentiality]
ip route get 1.1.1.1                  # "dev <card>": the card to watch (sends nothing)
readlink -f /sys/class/net/<card>/device/driver    # the card's driver
```

- **BTF** lets one compiled BPF program fit any kernel: the kernel
  relocates the program's struct offsets at load time (CO-RE, "compile
  once, run everywhere"). Without it you'd need a rebuild per kernel.
- **Lockdown "confidentiality"** forbids BPF from reading kernel memory,
  which the handshake tracepoint needs. "integrity" (common with Secure
  Boot) is fine.
- **The driver** decides the XDP mode. Native XDP runs inside the driver,
  before the kernel allocates anything for the packet. Drivers with it
  include `virtio_net` (most cloud VMs and KVM), `vmxnet3` (VMware, kernel
  6.6+), `ena` (AWS), `hv_netvsc` (Hyper-V/Azure), `ixgbe`/`i40e`/`ice`/
  `igb`/`igc`/`mlx5_core` (server cards), `veth`. Anything else runs in
  generic mode: same detection, more CPU.

### B2. Install the packages

```bash
# Ubuntu (and Mint, Pop!_OS)
sudo apt update
sudo apt install -y gcc make libc6-dev clang llvm libbpf-dev libelf-dev zlib1g-dev \
    libcap2-bin pkg-config python3 python3-venv iproute2 curl ca-certificates \
    linux-tools-common linux-tools-$(uname -r)

# Debian 13
sudo apt update
sudo apt install -y gcc make libc6-dev clang llvm libbpf-dev libelf-dev zlib1g-dev \
    libcap2-bin pkg-config python3 python3-venv iproute2 curl ca-certificates bpftool

# Fedora
sudo dnf install -y gcc make glibc-devel clang llvm libbpf-devel elfutils-libelf-devel \
    zlib-devel libcap pkgconf-pkg-config python3 iproute curl ca-certificates bpftool

# Arch, Manjaro (Arch updates the whole system with new packages: -Syu)
sudo pacman -Syu --needed gcc make clang llvm libbpf libelf zlib libcap pkgconf python \
    iproute2 curl ca-certificates bpf
```

| Package | Why |
|---|---|
| gcc, make, libc headers | Build the loader, a small C program |
| clang, llvm | Compile C into BPF bytecode (`clang -target bpf`); the kernel's verifier checks it and its JIT turns it into machine code |
| bpftool | Writes `vmlinux.h` (every kernel type, from BTF) and the "skeleton" header that embeds the BPF program in the loader |
| libbpf | The library the loader uses to load and attach programs, plus `bpf_helpers.h` for the BPF side |
| libelf, zlib | libbpf reads the compiled BPF object, an ELF file, through them |
| libcap tools | `setcap`: gives the loader its three capabilities instead of root |
| pkg-config | Reports libbpf's version |
| python3, venv | The sensor; the service gets its own private Python environment |
| iproute2 | `ip`: cards, routes, gateway |
| curl, ca-certificates | The GeoIP download, over HTTPS |

On Ubuntu, `linux-tools-$(uname -r)` is bpftool built for your exact
kernel; `$(uname -r)` is replaced by your kernel version before the
command runs. On a cloud kernel without that package, use
`linux-tools-generic`.

### B3. Check the toolchain

```bash
bpftool version                   # must run. Ubuntu: if it says "not found for kernel",
                                  #   use /usr/lib/linux-tools/*/bpftool directly
clang --version                   # 14 or newer
pkg-config --modversion libbpf    # 1.3 or newer (the loader attaches with TCX, new in 1.3)
python3 --version                 # 3.12 or newer
```

### B4. Build, as yourself

```bash
python3 -m venv .venv                                     # a private Python just for building
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip wheel --wheel-dir build/wheels .  # pwdog + its one dependency as wheel files
make bpf                                                  # XDP program + loader -> build/bpf/pwdog-loader
```

If `bpftool` only works by its full path: `make bpf BPFTOOL=/usr/lib/linux-tools/<version>/bpftool`.

`make bpf` runs four commands (you see them printed): bpftool dumps the
kernel's BTF into `vmlinux.h`; clang compiles `bpf/pwdog.bpf.c` to BPF;
bpftool wraps that object into `pwdog.skel.h`; the C compiler builds the
loader around it with hardening flags (stack protector, fortify, full
RELRO, PIE).

### B5. GeoIP (optional)

```bash
scripts/fetch_geoip.sh geoip      # -> geoip/dbip-city-lite.mmdb and geoip/dbip-asn-lite.mmdb
```

### B6. Write the configuration for this machine

```bash
ip route get 1.1.1.1                          # note the card after "dev"
ip route show default                         # note the gateway after "via"
resolvectl dns 2>/dev/null || cat /etc/resolv.conf    # note the DNS servers (skip 127.0.0.53)

PYTHONPATH=src .venv/bin/python scripts/service_config.py config/config.json \
    --admin-uid $(id -u) --interface <card> --mode alert_only \
    --clear-allowlist --allow <gateway>/32 --allow <dns-server>/32 \
    > build/service-config.json
```

`config/config.json` is the tested configuration (thresholds, timeouts).
This command copies it and changes only: the card, the mode, the
allowlist (`--clear-allowlist` drops the author's lab address), your user
id as an admin of the control socket, and the paths to where the service
keeps its logs and socket. It then validates the result with the sensor's
own config loader, so a typo fails here, not in the service.

### B7. Install the system files

```bash
# 1. A system account for the service: no password, no shell, no home.
sudo groupadd --system pwdog
sudo useradd --system --gid pwdog --no-create-home --home-dir /var/lib/pwdog \
    --shell /usr/sbin/nologin pwdog
sudo usermod --append --groups pwdog $(id -un)     # you: read logs, use `pwdog`

# 2. The loader: owned by root, runnable by group pwdog only, with exactly
#    three capabilities (load BPF, attach to a card, read kernel structs).
sudo install -d -m 0755 /usr/local/libexec/pwdog
sudo install -o root -g pwdog -m 0750 build/bpf/pwdog-loader /usr/local/libexec/pwdog/pwdog-loader
sudo setcap cap_bpf,cap_net_admin,cap_perfmon=ep /usr/local/libexec/pwdog/pwdog-loader

# 3. The service's own Python, filled only from the wheels you just built.
sudo python3 -m venv --clear /opt/pwdog/venv
sudo /opt/pwdog/venv/bin/pip install --no-index --find-links build/wheels pwdog
sudo ln -sf /opt/pwdog/venv/bin/pwdog /usr/local/bin/pwdog

# 4. Config (readable by root and group pwdog only) and GeoIP files.
sudo install -d -o root -g pwdog -m 0750 /etc/portwatchdog
sudo install -o root -g pwdog -m 0640 build/service-config.json /etc/portwatchdog/config.json
sudo install -d -o root -g pwdog -m 0750 /usr/local/share/pwdog/geoip
sudo install -o root -g pwdog -m 0640 geoip/*.mmdb /usr/local/share/pwdog/geoip/   # if you did B5

# 5. The systemd unit and the uninstaller.
sudo install -m 0644 systemd/pwdog.service /etc/systemd/system/pwdog.service
sudo install -m 0755 scripts/uninstall.sh /usr/local/sbin/pwdog-uninstall
```

`install` copies a file and sets its owner and permissions in one step,
so there is never a moment where it exists with the wrong ones. Read
`systemd/pwdog.service`: its comments explain each sandbox line.

### B8. Start it and prove it runs

```bash
sudo systemctl daemon-reload            # systemd re-reads its unit files
sudo systemctl enable pwdog             # start at every boot
sudo systemctl restart pwdog            # start now (restart also picks up new code)
sudo pwdog status                       # must answer, with "interface <card> (native XDP)"
```

Then [step 5 of Option A](#step-5-log-out-and-back-in-once) onwards.

---

## Uninstall

```bash
sudo pwdog-uninstall            # remove the service and programs; keep config, logs, user
sudo pwdog-uninstall --purge    # remove everything, including config, logs and the pwdog user
pwdog-uninstall --dry-run       # only list what would be removed
```

The default keeps `/etc/portwatchdog` (your settings) and `/var/log/pwdog`
(the event log is evidence) so a reinstall picks up where you left off.
Stopping the service is what detaches the XDP program: it lives only as
long as the loader holds it open. The uninstaller checks that nothing is
left on the card. Your `portwatchdog` folder is not touched; delete it
yourself if you want.

## Troubleshooting

| You see | Fix |
|---|---|
| `[fail] ... no /sys/kernel/btf/vmlinux` | A custom or very old kernel. Boot your distro's stock kernel |
| `[fail] systemd is not running` | You are in WSL or a container. Use a VM or a real machine |
| `[fail] no default route` | No internet route to guess the card from: `./scripts/install.sh --interface <card>` |
| `libbpf ... older than 1.3` / `Python ... older than 3.12` | The distro release is too old (Ubuntu 22.04, Debian 12). Use a newer release |
| `bpftool: none that runs` (Ubuntu) | `sudo apt install linux-tools-generic`, then re-run |
| `download failed` at GeoIP | Fine, it's optional. Later: `make install-geoip` |
| `the service did not come up` | The 30 log lines printed above it say why. Often a wrong `--interface`. More: `sudo journalctl -u pwdog -e` |
| `pwdog: permission denied: /etc/portwatchdog/config.json` | Log out and back in once (step 5), or `sg pwdog -c 'pwdog status'` |
| `generic XDP` in status | Your card's driver has no native XDP. Detection is the same; it costs more CPU at high packet rates |
| `udp: detection OFF` in status | Kernel older than 6.6 (no TCX). TCP detection is unaffected |
| `unknown distro` | Install the packages from B2 under your distro's names, then `./scripts/install.sh --skip-deps` |

## How the installer was tested

- Fresh Ubuntu 24.04 machines with systemd (privileged containers with
  their own network card), three ways: as a normal user with sudo, with
  `sudo ./scripts/install.sh`, and as root. Each ended with the service
  running in native XDP mode, and an `nmap -sS` from a second machine
  produced `syn_scan` alerts within a second.
- Re-running the installer keeps the existing config; `pwdog-uninstall`
  leaves no XDP program attached; `--purge` leaves nothing behind.
- `tests/test_install.py` pins the decisions for every distro family
  (package lists, distro detection, card and allowlist detection, refusals).
- Debian, Fedora and Arch have not yet been run end to end (see the table
  at the top). Reports welcome.
