# PortWatchdog setup reference

Every setup and command the PortWatchdog lab needs, in one place. Open it
whenever you set something up or forget a command. **Rule: every new setup is
added here as its own section** (why, steps, what you should see, fixes), and
its commands join the quick reference. This file replaces the "PWD lab
handbook" doc from October; the doc is no longer updated.

Last updated: 2026-12-08 (moved into the repo; added Phase 0 checks, eBPF toolchain, pull requests).

Contents: [Lab at a glance](#the-lab-at-a-glance) · [Quick reference](#quick-reference) ·
[VMware](#vmware-workstation) · [pwdog-dev](#pwdog-dev-ubuntu-2404) ·
[pwdog-attacker](#pwdog-attacker-kali) · [Lab network](#the-lab-network) ·
[Git and GitHub](#git-and-github) · [Pull requests](#pull-requests) ·
[Python environment](#python-environment) · [eBPF toolchain](#ebpf-toolchain) ·
[Environment check](#environment-check-make-verify) · [Build and run](#build-and-run-the-sensor) · [Logs](#logs) · [Scan harness](#scan-harness) · [Troubleshooting](#troubleshooting) · [Installer](#install-on-any-machine-the-installer-adr-0025) ·
[Coming setups](#coming-setups)

Words in `<angle brackets>` are placeholders: replace them, brackets included.

## The lab at a glance

Two VMs on your laptop share one private cable, and GitHub holds the online copy of the code.

| Machine | Job | System | Lab address | Network cards | Repo folder |
|---|---|---|---|---|---|
| pwdog-dev | Runs PortWatchdog (the defender) | Ubuntu 24.04.5 Desktop | 10.10.10.10/24 | 1: NAT · 2: LAN segment pwdog-lab, **vmxnet3** | `/home/abi/code/portwatchdog` |
| pwdog-attacker | Runs nmap, hping3, the test harness | Kali (your existing VM) | 10.10.10.20/24 | 1: NAT · 2: LAN segment pwdog-lab | `~/code/portwatchdog` |
| GitHub | Online copy of the code | — | github.com/Abi-008/portwatchdog | — | — |
| Your laptop | Hosts both VMs in VMware Workstation | Windows 11 | not on pwdog-lab | — | — |

Two rules that keep the lab safe: **aim scans only at 10.10.10.10**, and
**disconnect Kali's NAT card before any scan test** (see VMware below).

## Quick reference

**Keys**

| Keys | What they do |
|---|---|
| Ctrl+Alt+T | Open a terminal (Ubuntu) |
| Ctrl+Shift+C / Ctrl+Shift+V | Copy / paste inside a terminal |
| Tab | Finish a file or folder name |
| ↑ | Bring back the last command |
| Ctrl+C | Stop the running command |
| Ctrl+Alt | Free your mouse from a VMware window |

**Files and folders**

| Command | What it does |
|---|---|
| `pwd` | Print the folder you're in |
| `ls` · `ls -a` | List this folder · including hidden files |
| `cd <folder>` · `cd ..` · `cd ~` | Go into a folder · up one level · home |
| `mkdir -p <a/b>` | Make folders, parents included |
| `cat <file>` | Print a file |
| `<command> \| tee <file>` | Show output and save it to a file |
| `gnome-text-editor <file> &` | Open a file in Ubuntu's text editor |

**System and packages**

| Command | What it does |
|---|---|
| `sudo <command>` | Run one command as administrator |
| `sudo apt update` | Refresh the list of available versions |
| `sudo apt full-upgrade -y` | Install every available update |
| `sudo apt install -y <names>` | Install programs |
| `sudo reboot` · `sudo poweroff` | Restart · shut down |
| `lsb_release -d` · `uname -r` | Ubuntu/Kali version · kernel version |

**Network**

| Command | What it does |
|---|---|
| `ip -br addr` | One line per network card, with its address |
| `ethtool -i <card>` | Show a card's driver (expect `vmxnet3` on pwdog-dev's lab card) |
| `sudo nmcli connection add type ethernet ifname <card> con-name pwdog-lab ipv4.method manual ipv4.addresses <address>/24` | Save a fixed address for a card |
| `sudo nmcli connection up pwdog-lab` | Switch that setting on |
| `nmcli connection show` · `sudo nmcli connection delete pwdog-lab` | List saved settings · remove one to redo it |
| `ping -c 3 <address>` | Send three "are you there?" packets |

**Git**

| Command | What it does |
|---|---|
| `git clone <ssh address>` | Download a repo and its history |
| `git status` | Look: what changed? |
| `git add .` · `git add <file>` | Pack: everything · one file |
| `git commit -m "<what you did>"` | Seal: save a labelled snapshot |
| `git push` · `git pull` | Ship to GitHub · download from GitHub |
| `git log --oneline` · `git diff` | List snapshots · show changed lines before packing |
| `git switch <branch>` · `git branch -a` | Move to a branch · list branches |
| `git fetch origin` | Download new branches and commits without changing your files |
| `git restore <file>` | Throw away unpacked changes to one file |

**Python and project**

| Command | What it does |
|---|---|
| `make help` | List the project's commands |
| `make install` | Create `.venv` if needed and install pwdog + test tools into it |
| `make test` · `make lint` | Run the tests · run the static checks |
| `make verify IFACE=<card>` | Check kernel, BTF, NIC driver, BPF toolchain |
| `make env-report IFACE=<card>` | Same, saved to `notes/env-report.txt` |
| `source .venv/bin/activate` · `deactivate` | Enter · leave the venv (once per terminal) |
| `pytest <file> -k <word>` | Run only matching tests (venv active) |
| `tar -tzvf <file>.tar.gz` · `tar -xzvf <file>.tar.gz` | List an archive first · then unpack it |

**eBPF**

| Command | What it does |
|---|---|
| `bpftool version` | Check bpftool works for the running kernel |
| `ls -l /sys/kernel/btf/vmlinux` | Check the kernel ships BTF |
| `sudo bpftool prog show` · `sudo bpftool map show` | List loaded BPF programs · maps |
| `make bpf` · `make install-loader` · `make run` | Build · install with capabilities · run the sensor |
| `make run-log` · `make score` | Sensor with alerts saved · score a harness run |
| `make logs` · `make profiles` | Log summary and chain check · attacker profiles, worst first |
| `make geoip` | Download the free offline GeoIP databases (monthly) |
| `make status` | What the running sensor is doing (control socket) |
| `pwdog.ctl blocks` · `unblock <ip>` · `unblock --all` | Active blocks · lift one · lift all (enforce mode) |
| `make install-service` · `make uninstall-service` | Run the sensor as a boot-time service · remove it |
| `./scripts/install.sh` · `make check` · `sudo pwdog-uninstall` | Install on any machine (docs/INSTALL.md) · machine check only · remove |
| `make check-sandbox` | Prove the service can't use the network (each lockdown layer on its own) |
| `pwdog status` · `pwdog logs stats` · `pwdog blocks` | The one command once the service is installed (`pwdog help`) |
| `sudo systemctl restart pwdog` · `journalctl -u pwdog -f` | Restart the service · follow its output |
| `make notify` · `make install-notifier` | Desktop pop-ups in this terminal · start them with every login |
| `sudo python3 scripts/harness.py run --target 10.10.10.10` | (Kali) Run the scan scenarios (`--suite all` for the Phase 11 matrix) |
| `make score-service` | Score a harness run against the service's journal |
| `getcap /usr/local/libexec/pwdog/pwdog-loader` | Show the loader's capabilities |

Memory hooks: where am I (`pwd`), what's here (`ls`), go there (`cd`) · look, pack, seal, ship (`status`, `add`, `commit`, `push`).

## VMware Workstation

VMware is a hypervisor: a program that pretends to be a whole computer (CPU,
memory, disk, network cards) so another operating system can run in a window.
Each pretend computer is a virtual machine (VM).

### Create the pwdog-dev VM

1. File → New Virtual Machine → Typical → Next.
2. **I will install the operating system later** → Next. This skips Easy Install, which picks the username for you and can leave it without admin rights.
3. Guest OS Linux, version Ubuntu 64-bit → Next. Name `pwdog-dev` → Next.
4. Disk 40 GB, Split virtual disk into multiple files → Next.
5. Customize Hardware: Memory 6144 MB (4096 on an 8 GB laptop) · Processors 4 · CD/DVD → Use ISO image → the Ubuntu .iso · Network Adapter → NAT.
6. Add the lab card (next recipe), then Close → Finish.

### Add a card on the lab cable (any VM)

VM powered off → VM → Settings → Add… → Network Adapter → Finish → select it →
**LAN segment**. First time only: LAN Segments… → Add → `pwdog-lab` → OK. Pick pwdog-lab → OK.

NAT reaches the internet through your laptop, like a phone hotspot. A LAN
segment is a private cable only the VMs you plug in share: no internet, no
router handing out addresses, Windows isn't on it.

### Make pwdog-dev's lab card vmxnet3 (the .vmx edit)

**Why.** XDP runs inside the network card's driver. VMware's default card
(`e1000`) has no XDP support; its paravirtual card, `vmxnet3`, has native XDP
since Linux 6.6. The menus don't offer a card type, so it goes in the settings file.

1. Power the VM off and **close VMware completely** (an open VMware can overwrite the file).
2. File Explorer → `Documents\Virtual Machines\pwdog-dev\` → right-click `pwdog-dev.vmx` → Open with → Notepad.
3. Lines starting `ethernet1.` describe the second card. Change `ethernet1.virtualDev = "e1000"` to the line below, or add it at the end if missing:
   ```
   ethernet1.virtualDev = "vmxnet3"
   ```
4. Ctrl+S, close Notepad, reopen VMware. Check inside Ubuntu with `ethtool -i <card>` → `driver: vmxnet3`.

### Cut or restore a card while the VM runs

VM → Removable Devices → Network Adapter → Disconnect (or Connect). Use it on
Kali's NAT card before every scan test so the attacker reaches only the lab.

### Snapshots

A snapshot freezes the whole VM so you can return to that moment: a git commit
for a whole machine. Take: VM → Snapshot → Take Snapshot. Return: VM → Snapshot
→ Revert, or Snapshot Manager. Existing: `clean-install`, `lab-ready`. Take one
before any risky change. **Push before you revert**: reverting throws away
unpushed code on that VM.

### Power

Shut Down Guest (or `sudo poweroff`) is a normal shutdown, use this. Power Off
pulls the plug, only if frozen. Suspend is closing a laptop lid.

## pwdog-dev: Ubuntu 24.04

**Why 24.04 and not 26.04:** 26.04's desktop is Wayland-only, which breaks the
planned notifier; it swaps core commands for Rust rewrites; the eBPF material
we rely on targets 24.04. 24.04 gets security updates until 2029.

### Install

Download from releases.ubuntu.com/24.04 → 64-bit PC (AMD64) desktop image (not
the big button on ubuntu.com, which gives 26.04). Power on → Try or Install
Ubuntu → Interactive installation → Default selection → Erase disk (the VM's
virtual disk only) → name Abi, computer `pwdog-dev`, user `abi` → Kolkata → Install → Restart.

### First setup

```bash
sudo apt update && sudo apt full-upgrade -y   # every update, then
sudo reboot                                    # restart into the new kernel
lsb_release -d                                 # expect: Ubuntu 24.04.x LTS
# git: version control · python3-venv/pip: per-project Python libraries
# build-essential: C compiler · ethtool: card details · tcpdump: print packets · curl: downloads
sudo apt install -y git python3-venv python3-pip build-essential ethtool tcpdump curl
```

Then snapshot `clean-install`.

## pwdog-attacker: Kali

Your existing Kali VM keeps everything; it only gains a lab card (recipe above,
default card type is fine: the attacker doesn't run XDP). If you still log in
with kali/kali, run `passwd` now. Tools:

```bash
nmap --version && hping3 --version     # both should print a version
sudo apt install -y nmap hping3        # only if one is missing
```

Kali is rolling-release: updates are big, never start one right before a test.

## The lab network

An IP address is a machine's address on a network. `/24` means the first three
numbers name the network and the last names the machine, so 10.10.10.10 and
10.10.10.20 can talk directly. A LAN segment has no router (no DHCP), and the
test harness needs the victim at the same address every run, so we fix them by hand.

**Find the lab card:** `ip -br addr`. Ignore `lo`; the NAT card has a 192.168.x.x
address; the lab card is the other one (pwdog-dev: like `ens37` or `ens160`,
Kali: usually `eth1`).

```bash
# pwdog-dev (use your card name in place of ens37)
sudo nmcli connection add type ethernet ifname ens37 con-name pwdog-lab \
     ipv4.method manual ipv4.addresses 10.10.10.10/24
sudo nmcli connection up pwdog-lab     # comes back by itself after every restart

# Kali (use your card name in place of eth1)
sudo nmcli connection add type ethernet ifname eth1 con-name pwdog-lab \
     ipv4.method manual ipv4.addresses 10.10.10.20/24
sudo nmcli connection up pwdog-lab
```

**You should see:** `Connection successfully activated`; `ip -br addr` shows the
address; from Kali, `ping -c 3 10.10.10.10` ends with `0% packet loss`.
Wrong card or address: `sudo nmcli connection delete pwdog-lab` and add it again.

## Git and GitHub

Git saves snapshots (commits) of a folder so you can see what changed and go
back. GitHub keeps a copy online. `origin` is git's nickname for the GitHub
copy; `main` is the main line of history.

### Once per machine

```bash
git config --global user.name "Abinesh G"
git config --global user.email "<id>+Abi-008@users.noreply.github.com"   # GitHub → Settings → Emails
ssh-keygen -t ed25519 -C "pwdog-dev"    # Enter for default file, then a passphrase
cat ~/.ssh/id_ed25519.pub               # the PUBLIC half: paste into GitHub → Settings → SSH keys
ssh -T git@github.com                   # expect: Hi Abi-008! You've successfully authenticated
```

One key per machine, so a compromised VM costs only its own key. The private key
never leaves the machine; GitHub sends a challenge only it can answer.

### Get the repo onto a machine

```bash
mkdir -p ~/code && cd ~/code
git clone git@github.com:Abi-008/portwatchdog.git
cd portwatchdog
```

### The daily loop

```bash
git pull                       # sit down: get what the other VM pushed
# ... work ...
git status                     # look
git add <files>                # pack
git commit -m "Phase N: <what changed>"   # seal
git push                       # stand up: ship
```

## Pull requests

**Why.** From now on, changes arrive as a *branch* plus a *pull request* (PR)
instead of straight onto `main`. A branch is a separate line of commits; `main`
is untouched until you merge. The PR page on GitHub shows every changed line
and lets you comment before anything lands. This is how professional teams
review code, and a reviewed history reads well to an interviewer.

### Try a PR's branch on pwdog-dev before merging

```bash
cd ~/code/portwatchdog
git fetch origin                          # download new branches; your files don't change
git switch <branch-name>                  # the branch named on the PR page
make install && make test                 # install and run the tests
make verify IFACE=<card>                  # environment check (see below)
```

### Merge it

On the PR page → **Merge pull request** → Confirm. Then on each VM:

```bash
git switch main
git pull                                  # main now has the merged work
```

**Fixes:** `error: pathspec '<branch>' did not match` → run `git fetch origin`
first. `Your local changes would be overwritten` → `git status`, then commit or
`git restore <file>` the change before switching.

## Python environment

A virtual environment (`.venv` inside the repo) is a private folder of Python
libraries for one project, so installing pytest can't break Ubuntu's own Python
tools. It's in `.gitignore`, never committed.

```bash
sudo apt install -y python3-venv          # once per machine (already in First setup)
make install                              # creates .venv, installs pwdog editable + pytest + ruff
make test                                 # expect: all passed
```

`make` calls `.venv/bin/python` directly, so no activation is needed for make
targets. To run `pytest` or `python` by hand, `source .venv/bin/activate` first.

**Editable install** (`pip install -e .`) means Python imports `pwdog` straight
from `src/pwdog/`, so your edits take effect without reinstalling.

| You see | Fix |
|---|---|
| `error: externally-managed-environment` | You ran pip outside the venv: use `make install` |
| `ModuleNotFoundError: No module named 'pwdog'` | `make install` never ran on this machine |
| `.venv/bin/python: No such file` on `make test` | Run `make install` once |

## eBPF toolchain

**Why.** The kernel half of PortWatchdog is an XDP program written in C. It is
compiled not to x86 machine code but to BPF bytecode, which the kernel's
verifier checks and its JIT compiler turns into native code. That needs:

| Package | Gives you | Why we need it |
|---|---|---|
| `clang` | C compiler with a BPF backend (`clang -target bpf`) | Builds the XDP program |
| `llvm` | `llvm-strip` and friends | Strips debug sections from the BPF object |
| `libbpf-dev` | `bpf_helpers.h`, `bpf_endian.h`, the libbpf loader library | Helper declarations for BPF C; loading programs and maps |
| `linux-tools-common`, `linux-tools-$(uname -r)`, `linux-tools-generic` | `bpftool` for this kernel (and future ones) | Generates `vmlinux.h` from BTF; inspects loaded programs and maps |
| `libcap2-bin` | `setcap`, `getcap` | Running without root (Phase 1) |

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev libcap2-bin \
     linux-tools-common linux-tools-generic linux-tools-$(uname -r)
bpftool version          # expect: bpftool v7.x … using libbpf v1.x
```

`$(uname -r)` is replaced by your running kernel's version before the command
runs, so you get the bpftool built for exactly this kernel.
`linux-tools-generic` keeps it matched after future kernel updates.

| You see | Fix |
|---|---|
| `WARNING: bpftool not found for kernel …` | `sudo apt install -y linux-tools-$(uname -r)` (a kernel update since you installed) |
| `E: Unable to locate package linux-tools-…` | `sudo apt update` first; if still missing, you're on a non-Ubuntu kernel: `uname -r` and tell Claude |
| Later, when compiling: `'asm/types.h' file not found` | `sudo apt install -y gcc-multilib` |

## Environment check: `make verify`

**Why.** Three facts about pwdog-dev decide how the kernel side is built:

- **Kernel version.** 5.8 added `CAP_BPF` (run without root) and the BPF ring
  buffer (how XDP hands events to Python). 6.6 added native XDP to vmxnet3.
- **BTF** (`/sys/kernel/btf/vmlinux`). The kernel's description of its own
  data structures. With it, one compiled program adjusts its struct offsets to
  whatever kernel loads it (CO-RE: compile once, run everywhere). Without it,
  you need kernel headers and a rebuild per kernel.
- **NIC driver.** Native XDP runs inside the driver before the kernel allocates
  its packet structure (`sk_buff`). Without driver support the kernel falls
  back to *generic* XDP, which runs after that allocation and loses most of the speed.

`make verify` checks those plus the toolchain. It only reads; it never needs sudo.

```bash
cd ~/code/portwatchdog
ip -br addr                              # find the lab card's name (the 10.10.10.10 one)
make verify IFACE=ens37                  # your card name; omit IFACE to auto-detect the 10.10.10.x card
make env-report IFACE=ens37              # same, saved to notes/env-report.txt
git add notes/env-report.txt
git commit -m "Phase 0: environment report for pwdog-dev"
git push
```

**You should see** on pwdog-dev, once the eBPF toolchain is installed:

```
[PASS] kernel     6.8.0-…-generic (>= 6.6: vmxnet3 native XDP available)
[PASS] btf        /sys/kernel/btf/vmlinux present (… bytes): CO-RE builds will work
[PASS] nic        ens37 driver vmxnet3: native XDP
[PASS] clang      18.1.3
…
summary: 0 failed, 0 warnings
```

Each `[WARN]`/`[FAIL]` line is followed by a `fix:` line. Rerun after any
kernel update or VM hardware change, and commit the new report.

| You see | Meaning | Fix |
|---|---|---|
| `[WARN] nic … e1000 … generic mode only` | The .vmx edit didn't stick | Power off, close VMware, redo the .vmx edit |
| `[FAIL] btf …` | Kernel built without BTF | Not your mistake: commit the report as is, it changes the toolchain |
| `[FAIL] bpftool / libbpf / clang` | Toolchain not installed | Run the eBPF toolchain section |
| `[WARN] venv` | You ran it without activating the venv | Harmless for `make verify` |
| `[WARN] nic no interface given…` | No card has a 10.10.10.x address | Pass `IFACE=<card>`, or fix the lab network |

## Build and run the sensor

**Why.** The XDP program is C compiled to BPF bytecode, plus a small C
loader that attaches it. The loader is the only file that gets capabilities
(ADR-0011), so it is installed root-owned where you can't swap it.

```bash
cd ~/code/portwatchdog
make bpf                 # builds build/bpf/pwdog-loader (no sudo)
make install-loader      # sudo: copies it to /usr/local/libexec/pwdog/ and grants 3 capabilities
make run                 # the sensor, as you (not root); Ctrl+C stops it
```

`make install-loader` ends by printing
`/usr/local/libexec/pwdog/pwdog-loader cap_bpf,cap_net_admin,cap_perfmon=ep`.
Re-run it after every `make bpf` (a rebuilt file has no capabilities).

**You should see** from `make run`: a `started` line with `"xdp_mode":"native"`,
then one `packet` line per TCP segment that reaches `ens160`. From Kali:
`sudo nmap -sS -p 1-100 10.10.10.10` gives one `"flags":"S"` line per port;
`sudo nmap -sX -p 80 10.10.10.10` gives `"flags":"FPU"` (Xmas).

**Kernel tests:** `make test-bpf` (sudo) builds a private two-namespace
network and checks probes, blocking, expiry, verification and fail-open. It
never touches `ens160`.

| You see | Fix |
|---|---|
| `bpftool: command not found` / `WARNING: bpftool not found for kernel` | Run the eBPF toolchain section |
| `loader not found: /usr/local/libexec/pwdog/pwdog-loader` | `make install-loader` |
| `load failed: Operation not permitted` | Capabilities missing: `make install-loader` again (rebuilds lose them) |
| `"xdp_mode":"generic"` | The card isn't vmxnet3: `make verify IFACE=ens160` |
| No `packet` lines during a scan | Scanning the wrong address, or Kali's lab card is down: `ping -c 3 10.10.10.10` from Kali |
| `make bpf` stops with `error: … [-Werror,…]` in `bpf/pwdog.bpf.c` | The BPF build treats any warning in our own C as an error, on purpose. Paste the output into the PWD project. Warnings inside the generated `build/bpf/vmlinux.h` are hidden (it is passed as a system header), so a clean build prints no warnings at all |

## Logs

**Why.** Alerts on screen vanish when the terminal closes. The sensor also
writes every record to `logs/` in the repo folder (Phase 5):
`detected_scans.log` (alerts), `tool_logs.log` (start/stop, loader status),
`blocked_ips.log` (enforcement, from Phase 9), `network_logs.log` (only with
`"raw_events": true`), and the database `logs.db`.

**Steps.** Nothing to set up: `make run` or `make run-log` creates `logs/`.
To look at it:

    make logs

This prints counts by type and severity, checks the hash chain, and shows the
10 newest events. For more:

    .venv/bin/python -m pwdog.logs query --type syn_scan --since 1h
    .venv/bin/python -m pwdog.logs query --severity high
    .venv/bin/python -m pwdog.logs verify

**You should see** `OK: <n> rows, chain intact` from `verify`.

| You see | Fix |
|---|---|
| `pwdog: logs is world-writable` | `chmod 750 logs` |
| `TAMPERED: row …` | A stored record was edited or deleted. Keep the database as evidence and start a fresh `logs/` |
| `no log database at …` | The sensor hasn't run from this folder yet, or use `--dir` |

## Scan harness

**Why.** A detector is only as good as the attacks you've checked it against.
The harness runs nineteen fixed scenarios from Kali, records when each ran,
and scores the sensor's alerts against them. Its results table is the evidence
for the README.

- Phase 3 (they run first): a slow `-T1` scan (about 3 minutes), a SYN scan
  hidden in 8-byte fragments (`-f`), and overlapping fragments
  (`scripts/frag_probe.py`). They go first because a slow scan from a source
  the fast detector already flagged is, correctly, not reported again.
- Phase 2: SYN, FIN, NULL, Xmas, ACK, Maimon, connect, one invalid SYN+FIN
  packet.
- Phase 4: a DNS zone-transfer attempt (`dig AXFR`), an ANY query, a server
  version probe (`dig CH TXT version.bind`), a `dirb` directory brute force,
  a 30-second `nikto` run, one Nmap NSE `http-title` request (its
  User-Agent names Nmap; current Nikto's does not), and one request with a spoofed
  `X-Forwarded-For: 127.0.0.1`. `dirb` runs before `nikto` on purpose: after
  Nikto's thousands of paths, dirb's 959 would not double the count, so they
  would not re-alert inside the cooldown.
- Last, a benign client (20 normal connections) that must raise nothing.

Run a subset with `--only slow,frag`. Restart the sensor between runs, since
its memory of earlier scans changes what counts as new.

**One-time on Kali:** the repo is at `~/code/portwatchdog` (clone it as in
"Get the repo onto a machine" if it isn't). `nmap` and `hping3` are already there.

**Each run**, three terminals:

1. pwdog-dev, terminal A: `cd ~/code/portwatchdog && python3 -m http.server 8080`
   (the open port the benign, dirb, nikto and spoof scenarios talk to), and
   terminal A2: `cd ~/code/portwatchdog && python3 scripts/dns_listener.py`
   (a DNS server on 10.10.10.10:8053 that refuses everything; AXFR and ANY go
   over TCP, so a handshake has to complete before the query is sent)
2. pwdog-dev, terminal B: `cd ~/code/portwatchdog && make run-log` (leave it running)
3. Kali: disconnect the NAT card (VMware below), then
   `cd ~/code/portwatchdog && git pull && sudo python3 scripts/harness.py run --target 10.10.10.10`
   It takes about 8 minutes and writes `notes/harness/run.json`. Then
   `git add notes/harness/run.json && git commit -m "Harness run" && git push`
   (reconnect the NAT card first so the push reaches GitHub).
4. pwdog-dev: stop terminal B (Ctrl+C), then `git pull && make score`.

**Kali tools.** `nmap`, `hping3`, `dig`, `nikto` and `dirb` ship with Kali.
The harness checks for each one it needs and prints the `apt install` line
if one is missing.

**You should see** a table ending in `19/19 scenarios passed`, saved to
`notes/harness/results.md`. Commit it.

### Hands-off runs: Claude drives Kali over SSH

**Why.** The run above takes three terminals and a commit from Kali. With
this one-time setup, the Claude session on pwdog-dev copies the harness to
Kali, runs it over SSH, and scores it, with nothing for you to paste.

**One-time on Kali** (one line; it asks for your Kali password once):

    sudo systemctl enable --now ssh && mkdir -p ~/.ssh && chmod 700 ~/.ssh && curl -fsS http://10.10.10.10:8099/pwdog_kali.pub >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && echo "$USER ALL=(root) NOPASSWD: /usr/bin/python3, /usr/bin/nmap, /usr/sbin/hping3" | sudo tee /etc/sudoers.d/pwdog-harness && sudo chmod 440 /etc/sudoers.d/pwdog-harness && sudo visudo -c && whoami

What each part does:
- `systemctl enable --now ssh` starts Kali's SSH server, now and at every boot.
- The `curl` part adds a key that Claude generated on pwdog-dev
  (`~/.ssh/pwdog_kali`; it's not your GitHub key). The key line begins with
  `from="10.10.10.10"`, so Kali accepts it only from pwdog-dev's lab address.
  The file is served by a short-lived download server on pwdog-dev.
- The `sudoers.d` file lets your Kali user run python3, nmap and hping3 as
  root with no password, because raw-packet scans need root. Passwordless
  python3 is effectively full root **on Kali**. That's an accepted lab risk:
  Kali is a throwaway attacker VM with nothing secret on it, and only
  pwdog-dev's key can log in.
- `visudo -c` checks the file. A broken sudoers file can lock you out of sudo.

**You should see** `parsed OK` for each sudoers file, then your Kali username.

**pwdog-dev keeps its sudo password.** It's the machine being defended, and
"the detector host never grants passwordless root" is part of the
least-privilege design (ADR-0010/0011). After a phase changes the kernel or
loader C code, you run one line yourself: `make install-loader test-bpf`.

| You see | Fix |
|---|---|
| `curl: (7) Failed to connect` | The download server on pwdog-dev has stopped (it exits within the hour): ask Claude to start it again |
| `visudo: ... syntax error` | Run `sudo rm /etc/sudoers.d/pwdog-harness` and paste the line again |
| SSH from pwdog-dev says `Connection refused` | Kali's SSH server is off: `sudo systemctl enable --now ssh` |

| You see | Fix |
|---|---|
| `benign connect failed: Connection refused` | Terminal A isn't running the http.server |
| `dns_axfr` shows `none`, dig says `connection refused` | `scripts/dns_listener.py` isn't running on pwdog-dev |
| `refusing: … is outside the lab network` | Target must be 10.10.10.x |
| A scenario shows `none` | Was `make run-log` running during the run? Check `notes/harness/sensor.jsonl` has `alert` lines |
| Everything shifted by one scenario | VM clocks differ by more than 2 s: `timedatectl` on both; VMware Tools keeps them in sync |

### Test matrix (Phase 11)

**Why.** The 19 scenarios prove each rule fires. The matrix measures more:
- which scan types and speeds are caught, and how fast;
- what evasion tricks change;
- what isn't covered;
- whether normal traffic ever alerts.

Every scanning cell uses its own spare lab address (10.10.10.100-199), so
one cell can't hide or trigger another.

**Steps.** Have the service running (or `make run-log`), plus the two lab
servers on pwdog-dev (`python3 -m http.server 8080` and
`scripts/dns_listener.py`). Then, on Kali:

    sudo python3 scripts/harness.py run --target 10.10.10.10 --suite all

That takes about 25 minutes: the slow T1 cells and the 7-second-delay
scan dominate. On pwdog-dev, for its own internet traffic:

    python3 scripts/harness.py local

Then, with the service running:

    make score-service

or `make score` after `make run-log`.

**You should see** a table with one row per scenario (PASS, FAIL or INFO),
then the detection rate, the false-positive count, the time to first
alert, and `stray alerts: 0`. INFO rows are scans v2 doesn't detect (UDP,
SCTP, ICMP): they are listed, not hidden.

| You see | Fix |
|---|---|
| `refusing: pool ... must be a range inside the lab network` | Give `--pool 10.10.10.A-10.10.10.B` with unused lab addresses |
| Matrix cells all `none`, nmap says `failed to determine route` | The alias step failed: run the harness with sudo |
| Matrix cells `none` on a second run | The sensor still remembers those addresses (cooldowns): use another `--pool` range or restart the service |

## Troubleshooting

| You see | Means | Fix |
|---|---|---|
| Mouse stuck in the VM | VMware grabbed it | Ctrl+Alt |
| `Intel VT-x is disabled` | Virtualization off in BIOS | Tell Claude; change it together |
| Screen doesn't resize | VMware Tools missing | `sudo apt install -y open-vm-tools-desktop`, reboot |
| `abi is not in the sudoers file` | Easy Install set Ubuntu up | Recreate the VM with "install the OS later" |
| `Could not get lock /var/lib/dpkg/lock-frontend` | Background updates | Wait 5–10 minutes, retry |
| `bash: your: No such file or directory` (or similar) | A `<placeholder>` was typed literally; `<` means "read from a file" to bash | Replace it, brackets included: `make env-report IFACE=ens37` |
| `command not found` | Not installed, or typo | Check spelling; `sudo apt install -y <name>` |
| `ping` says `Destination Host Unreachable` | VMs not on the same cable | Both second cards on LAN segment pwdog-lab; check `ip -br addr` |
| `git push` rejected … fetch first | The other VM pushed first | `git pull`, then `git push` |
| `git push` asks for a username | Cloned with HTTPS | `git remote set-url origin git@github.com:Abi-008/portwatchdog.git` |
| `Permission denied (publickey)` | This machine's key isn't on GitHub | Redo "Once per machine" |
| Anything else | — | Paste the exact command and full output into the PWD project |

## Attacker profiles and GeoIP

**Why.** Each source that triggers an alert gets a profile (Phase 6): what it
did, when, a threat score that fades when it stops, whether its address is
proven (completed a handshake), an OS hint from its TTL, and, for internet
addresses, where it is. Locations come from a database file on disk, so no
attacker address is ever sent to an outside service.

**Steps.** Once, and then about monthly (DB-IP publishes a new file each
month). No sudo, no account:

    make install
    make geoip

`make install` adds the `maxminddb` library the profiler reads the files
with; `make geoip` downloads `geoip/dbip-city-lite.mmdb` and
`geoip/dbip-asn-lite.mmdb` (DB-IP Lite, CC BY 4.0: "IP Geolocation by
DB-IP"). `config/config.json` already points at them. After a scan:

    make profiles
    .venv/bin/python -m pwdog.profiles show 10.10.10.20

**You should see** one line per source, highest threat score first. Lab
addresses show `private` under "where": they are RFC 1918 and have no
location, which is correct. Real places appear on an internet-facing sensor.
The profiles live in `logs/attacker_profiles.json`.

| You see | Fix |
|---|---|
| `profiler_warning … GeoIP database not used: geoip/…: No such file` | Run `make geoip` (the sensor still runs, without locations) |
| `GeoIP disabled: the maxminddb package is not installed` | `make install` |
| `could not download dbip-city-lite` | Check the internet card (ens33) is up: `curl -I https://download.db-ip.com` |
| `profile store unreadable …; moved to …corrupt-…` | The file was damaged; it was kept for inspection and a fresh one started |
| `no profile store at logs/attacker_profiles.json` | No alerts yet, or run from the repo folder |

## Desktop notifications

**Why.** So you see an attack while it happens, without watching a terminal
(Phase 7). A small notifier runs as you, inside your desktop session, and
pops up new alerts from `logs/logs.db`. High-severity ones are urgent and
play a warning sound. Repeats from one attacker are grouped ("still
scanning") and there are at most 6 pop-ups a minute, so a scan storm can't
flood the screen.

**Steps.** Try it in a terminal on pwdog-dev's desktop (not over SSH),
from the repo folder, while the sensor runs in another terminal:

    make notify

To have it start by itself whenever you log in (no sudo):

    make install-notifier

To remove that again: `make uninstall-notifier`. Settings are under
`"notifier"` in `config/config.json` (`min_severity`, `source_cooldown`,
`max_per_minute`, `sound`).

**You should see** `pwdog-notifier: watching logs/logs.db`, then a pop-up
such as "SYN scan from 10.10.10.20" when Kali scans. Only new alerts pop up,
not old ones. Check the service with
`systemctl --user status pwdog-notifier`.

| You see | Fix |
|---|---|
| `no desktop session bus; printing alerts here` | You're over SSH or not in the desktop session: run it from a terminal on the desktop, or use `make install-notifier` |
| `no notify-send` | `sudo apt install libnotify-bin` |
| `sound off (no paplay/pw-play, or … missing)` | `sudo apt install pipewire-bin sound-theme-freedesktop` (or `pulseaudio-utils`), or set `"sound": false` |
| No pop-ups but no errors | The sensor must write to the same `logs/` (run both from the repo folder); check Do Not Disturb is off |

## Talk to the running sensor

**Why.** While the sensor runs you can ask it questions, or make it re-read
its config, without stopping it (Phase 8). It listens on a socket file,
`run/pwdog.sock` in the repo folder, that only your user can open. It is
not a network port: nothing outside pwdog-dev can reach it.

**Steps.** With `make run` going in one terminal, in another (same folder):

    make status
    .venv/bin/python -m pwdog.ctl top
    .venv/bin/python -m pwdog.ctl profile 10.10.10.20
    .venv/bin/python -m pwdog.ctl reload

After editing `config/config.json` you can also reload with
`kill -HUP <sensor pid>`. The allowlist, `mode` and `log_level` take effect
at once; anything else is listed as "needs restart".

**You should see** `PortWatchdog 0.1.0  up …` with packet, flow, alert and
profile counts. Add `--json` for the raw answer.

| You see | Fix |
|---|---|
| `no sensor is running (nothing answers on run/pwdog.sock)` | Start `make run`, from the repo folder |
| `pwdog: control socket: another sensor is already answering` | One sensor is already running; stop it first (Ctrl+C) |
| `not authorised` | Another user: add their uid to `control.read_uids` (or `admin_uids`) and reload |
| `'reload' needs admin rights` | That uid is read-only |
| `config not reloaded, old one kept: …` | Fix the listed problems in the file and reload again |

## Blocking attackers (enforce mode)

**Why.** By default the sensor only alerts (`"mode": "alert_only"`). In
enforce mode it also blocks (Phase 9): packets from the attacker are dropped
in the network card's driver (XDP) before Ubuntu even processes them. To keep
it from ever being turned against you, it blocks only a source that is both
**verified** (it completed a real TCP connection, so its address can't be
faked) and did something high risk **inside its own connections** (web or
DNS recon requests such as Nikto or dirb). Port scans alone never trigger a
block, because their packets can be forged with someone else's address;
they still alert, and you can block by hand (`ctl block`). It never blocks the allowlist, this machine, your
default gateway or your DNS servers. Every block expires (10 minutes the
first time, doubling for repeat offenders, at most a day).

**Steps.** First see what it *would* block: in alert_only mode the logs show
`would_block` lines (`.venv/bin/python -m pwdog.logs query --type would_block`).
To switch on blocking, set `"mode": "enforce"` in `config/config.json`
(allowlist your admin machine first), then, while the sensor runs:

    .venv/bin/python -m pwdog.ctl reload
    .venv/bin/python -m pwdog.ctl blocks

To undo:

    .venv/bin/python -m pwdog.ctl unblock 10.10.10.20
    .venv/bin/python -m pwdog.ctl unblock --all

Stopping the sensor (Ctrl+C) also removes every block at once.

**You should see** `blocked 10.10.10.20 for 600s` style lines from `blocks`,
a "Blocked … for 10 min" pop-up if the notifier runs, and every block with
its reasons in `logs/blocked_ips.log`. The `started` line lists the
addresses it will never block under `protected`.

| You see | Fix |
|---|---|
| `sensor is in alert_only mode` | Set `"mode": "enforce"` and `ctl reload` |
| `… is allowlisted: never blocked` / `protected` | Intended: those addresses can't be blocked |
| `enforcement_paused` in the logs | More than 20 automatic blocks in a minute: check for a false positive, then `ctl resume` |
| An attacker isn't blocked although it's high risk | It never completed a handshake (identity `unverified`), so its address may be forged: by design it is only alerted on |
| You blocked yourself | From the pwdog-dev console: `ctl unblock --all`, or stop the sensor |

## Run PortWatchdog as a service (systemd)

**Why.** `make run` stops when you close the terminal. As a service the
sensor starts at boot, restarts if it crashes, and runs locked down. It
runs as its own user `pwdog` instead of you or root, it holds no
capabilities once it has started, and it can't change its own code or
config (ADR-0021). You then operate it with one command, `pwdog`, from any
directory.

**Steps** (on pwdog-dev, in `~/code/portwatchdog`, with the branch merged and pulled):

    make install-service

It asks for your sudo password once. What it does:
- builds the loader;
- creates the system user and group `pwdog` and adds you to the group;
- installs the code into `/opt/pwdog`;
- writes `/etc/portwatchdog/config.json` from your `config/config.json`.
  It keeps your tuning and only moves the paths. An existing file is never
  overwritten.
- copies the GeoIP files;
- enables and starts `pwdog.service`.

Then **log out and back in once**, so your new `pwdog` group applies.
Until then, put `sudo` in front.

    pwdog status
    pwdog top
    pwdog logs stats
    pwdog profiles list
    sudo systemctl status pwdog
    journalctl -u pwdog -f

To change settings, edit `/etc/portwatchdog/config.json` (`sudoedit`), then
run `pwdog reload`, or `sudo systemctl restart pwdog` for settings that
need a restart. Before using `make run` again, stop the service with
`sudo systemctl stop pwdog`. Both can't attach to the network card at once.

If the desktop pop-ups are installed, run `make install-notifier` again so
that they follow the service's logs in `/var/log/pwdog`.

To remove the service: `make uninstall-service`. This keeps the config, the
logs and the `pwdog` user.

**You should see** `active (running)` from systemctl. In the journal, the
`started` line shows `"capabilities_dropped": true` and the pwdog uid.
These commands should all print zeros:

    grep Cap /proc/$(systemctl show -p MainPID --value pwdog)/status

| You see | Fix |
|---|---|
| `pwdog-ctl: no sensor is running` / `Permission denied` on the socket | Log out and in again (group), or use `sudo pwdog status` |
| Service fails, journal says `loader ... Operation not permitted` | The unit lost its `AmbientCapabilities`; reinstall with `make install-service` |
| `EBUSY` / XDP attach fails | `make run` or another sensor is attached: stop it |
| Journal says `refusing to run with capabilities` | The capability drop failed; report it, don't remove the check |
| `invalid configuration` | `sudo pwdog --config /etc/portwatchdog/config.json reload` shows the problem; fix with `sudoedit` |
| `pwdog status` says `network sandbox: off` for the service | The installed unit predates ADR-0023: run `make install-service` again |
| Service fails at start after an upgrade, journal shows `Address family not supported` | New code tried to open an IP socket. That is a bug to fix in the code, not a reason to add AF_INET back to the unit |

### The service has no network access (ADR-0023)

**Why.** The sensor reads attacker-controlled packets all day. If a bug
ever let an attacker run code inside it, ADR-0021 already makes sure that
code holds no capability. This makes sure it can't use the network
either: no phoning home, no sending the logs out, no attacking others from
this host. The sensor never needed the network. XDP watches the card from
inside the driver and needs no socket.

Two settings in `systemd/pwdog.service` do it, each on its own:

- `RestrictAddressFamilies=AF_UNIX AF_NETLINK`: the service can't even
  create a TCP, UDP, ICMP or raw socket (`socket()` fails with
  EAFNOSUPPORT). AF_UNIX is for the control socket and the journal,
  AF_NETLINK for asking the kernel about the card's addresses.
- `IPAddressDeny=any`: systemd attaches a packet filter to the service's
  cgroup that drops every IP packet it sends or receives (`connect()`
  fails with EPERM).

`PrivateNetwork=yes` is not used: it would put the service in an empty
network namespace with no `ens160` to attach XDP to.

**Steps.** It is part of the unit, so `make install-service` installs it
(run it again after pulling this change). Then prove each layer on its
own:

    make check-sandbox

It asks for your sudo password, then runs one small connection test as
the `pwdog` user three times: with no restriction, with only the first
setting, and with only the second. The target is Kali's SSH port
(10.10.10.20:22), so Kali must be on. It makes one TCP handshake and sends
no data. Another target: `sudo scripts/check_sandbox.sh <host> <port>`.

**You should see**

    baseline   CONNECTED
    layer 1    socket() refused: EAFNOSUPPORT
    layer 2    connect() refused: EPERM
    installed unit:
      RestrictAddressFamilies=AF_UNIX AF_NETLINK
      IPAddressDeny=::/0 0.0.0.0/0
      PrivateNetwork=no
    running sensor reports:
      "ip_sockets_refused":true
    PASS: each layer blocks egress on its own

and `pwdog status` has the line
`network sandbox: IP sockets refused (no egress possible)`.

| You see | Fix |
|---|---|
| `baseline could not connect` | Kali is off or SSH isn't running there; start it, or pass another reachable host and port |
| `layer 2` shows `CONNECTED` | The kernel or systemd lacks cgroup BPF support; check `systemctl --version` shows `+BPF_FRAMEWORK` |
| `"ip_sockets_refused":false` | The running unit is the old one: `make install-service` |

## UDP scan detection (ADR-0024)

**Why.** Until this change the sensor only understood TCP, so `nmap -sU`
went unseen. UDP has no handshake, so one datagram proves nothing; the
sensor now counts how many different ports each source touches. Two kernel
programs feed it: the XDP program (what arrives) and a new TCX egress
program on the same card (what this host sends: its own UDP, so the
answers to our DNS lookups are not mistaken for probes, and every "ICMP
port unreachable" our kernel sends back to a prober).

**Steps.** The loader changed, so it has to be installed again (one sudo
password prompt). On pwdog-dev, in `~/code/portwatchdog`, after pulling:

    make install-service

That rebuilds the BPF programs, installs the new loader and restarts the
service. Nothing else changes: same three capabilities, same network
lockdown (TCX attaches through the `bpf()` system call).

**You should see** in `pwdog status` a new line:

    udp: 0 datagrams  0 port-unreachables sent

Then, from Kali:

    sudo nmap -sU -p 2001-2020 10.10.10.10

and within a second the journal (`journalctl -u pwdog -f -o cat`) shows an
alert with `"type":"udp_scan"`, `"closed_ports"` (ports our kernel answered
as closed) and `"source_verifiable":false`. UDP alerts never block, even
in `enforce` mode: a UDP source address can be forged.

To run the whole UDP test suite hands-off (Claude does this over SSH):

    sudo python3 scripts/harness.py run --suite udp --target 10.10.10.10 --out notes/harness/run-udp.json

and on pwdog-dev, with `scripts/dns_listener.py --addr 10.10.10.20` running
on Kali, the replies-are-not-probes check:

    .venv/bin/python scripts/harness.py local --udp-peer 10.10.10.20 --out notes/harness/local.json

| You see | Fix |
|---|---|
| `udp: detection OFF (egress program not attached ...)` | The kernel is older than 6.6 (no TCX) or the loader is the old one: `uname -r`, then `make install-service` |
| No alert for an nmap `-sU` scan of fewer than 10 ports | By design: 10 distinct ports in 60 s (`detection.udp.port_threshold`) |
| `udp_traceroute` alerts | Someone ran a traceroute to this host (UDP to ports 33434+). Low severity, informational |
| nmap -sU takes minutes on Linux targets | Normal: Linux sends at most about one "port unreachable" a second per prober, and nmap slows down to match. Detection doesn't wait for that |

## Install on any machine: the installer (ADR-0025)

**Why.** Everything above is the lab, set up by hand. Anyone else installs
PortWatchdog with one command, `./scripts/install.sh` (or `make setup`),
or follows the same steps by hand. The full guide for strangers is
[docs/INSTALL.md](INSTALL.md); this section is what changed for the lab.

- `make install-service` now runs that same installer with the lab config:
  `scripts/install.sh --skip-deps --config config/config.json`. Same result
  as before (keeps `/etc/portwatchdog/config.json`, restarts the service),
  plus it checks the machine first and waits until `pwdog status` answers.
- `make check` (= `./scripts/install.sh --check`): machine check, no sudo.
- `make install-geoip`: download the GeoIP files and give them to the
  installed service (restarts it).
- `make uninstall-service` / `sudo pwdog-uninstall`: remove the service,
  keep config, logs and the `pwdog` user. `--purge` removes those too.

**Try a clean install on pwdog-dev** (what a stranger would do):

```bash
sudo cp -a /etc/portwatchdog ~/pwdog-etc-backup     # keep the lab config
sudo pwdog-uninstall --purge                         # or: sudo scripts/uninstall.sh --purge
./scripts/install.sh --interface ens160              # the lab card, not the NAT one
```

Without `--interface`, the installer picks the card with the default route,
which on pwdog-dev is the NAT card `ens33`, not the lab card. To put the
lab config back afterwards: `sudo cp ~/pwdog-etc-backup/config.json
/etc/portwatchdog/config.json && sudo systemctl restart pwdog`.

## Coming setups

Each lands here as its own section when its phase starts.

| Setup | Status | Covers |
|---|---|---|
| Python environment | Added | venv, editable install, `make test` |
| eBPF toolchain | Added 2026-12-08 | clang, libbpf, bpftool |
| Environment check | Added 2026-12-08 | `make verify`, `make env-report` |
| Pull requests | Added 2026-12-08 | Testing a branch, merging |
| Logs | Added 2026-12-09 | `logs/`, `make logs`, query and verify |
| Blocking attackers (enforce mode) | Added 2026-12-09 | `mode: enforce`, `ctl blocks/block/unblock`, rollback |
| Talk to the running sensor | Added 2026-12-09 | `make status`, `pwdog.ctl top/profile/reload`, SIGHUP |
| Desktop notifications | Added 2026-12-09 | `make notify`, `make install-notifier` |
| UDP scan detection | Added 2026-12-09 | `make install-service` (new loader), `udp` line in `pwdog status`, `--suite udp`, `local --udp-peer` |
| Service network lockdown | Added 2026-12-09 | `IPAddressDeny`, address families, `make check-sandbox` |
| Attacker profiles and GeoIP | Added 2026-12-09 | `make geoip`, `make profiles`, `pwdog.profiles show` |
| Scan harness | Added 2026-12-08, Phase 3/4 scenarios and Phase 11 matrix 2026-12-09 | Nineteen scenarios from Kali, DNS listener, `make run-log`, `make score`, hands-off runs over SSH |
| Build and run the sensor | Added 2026-12-08 | `make bpf`, `make install-loader` (capabilities instead of root), `make run`, `make test-bpf` |
| Test harness | Phase 2 | Running scans from Kali and reading results |
| VPS sensor | End of Phase 1 | Small cloud server, SSH lockdown, capture-only sensor |
| Run PortWatchdog as a service | Added 2026-12-09 | `make install-service`, `pwdog` command, `/etc/portwatchdog`, journal, uninstall |
| Installer (any machine) | Added 2026-12-10 | `./scripts/install.sh`, `make setup`/`check`/`install-geoip`, `pwdog-uninstall`; guide in docs/INSTALL.md |
| Vagrant | After the cut | One-command lab for strangers |
