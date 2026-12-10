#!/usr/bin/env bash
# install.sh: install PortWatchdog on this Linux machine with one command.
#
#   git clone https://github.com/Abi-008/portwatchdog.git
#   cd portwatchdog
#   ./scripts/install.sh            (or: make setup)
#
# Run it as your normal user: it asks for your sudo password when it needs
# root. Running it as root (a fresh VPS) works too. It does, in order:
#
#   1. Machine check: CPU type, kernel version, BTF, systemd, kernel
#      lockdown, which network card to watch and its XDP support. Things no
#      package can fix stop the install here, before anything is changed.
#   2. Packages: the compiler and BPF toolchain, libbpf, Python, through
#      this distro's package manager (apt, dnf, pacman or zypper).
#   3. Toolchain check: clang, bpftool, libbpf >= 1.3, Python >= 3.12.
#   4. Build, as you, in this folder: the XDP program, its loader and a
#      Python wheel. Nothing in the repo is written by root.
#   5. GeoIP (optional): the free offline DB-IP Lite databases. A failed
#      download is a warning; everything except country/ASN works without.
#   6. Configuration: /etc/portwatchdog/config.json for THIS machine: the
#      card that carries the default route, its gateway and DNS servers on
#      the allowlist, alert_only mode. An existing config is kept.
#   7. System install: the pwdog user and group, the loader with exactly
#      three file capabilities, a private virtualenv in /opt/pwdog, the
#      hardened systemd unit, the `pwdog` command, `pwdog-uninstall`.
#   8. Start and prove it works: waits for the service, then asks the
#      running sensor for its status over the control socket.
#
# Options (all optional):
#   --interface IFACE   watch this card instead of the default-route card
#   --mode MODE         alert_only (default) or enforce (may block sources)
#   --reconfigure       write a new config even if one exists (old one is
#                       saved as config.json.bak-<date>)
#   --config FILE       use FILE as the config as it is, only moving its
#                       paths to the service's (the lab VM: config/config.json)
#   --no-geoip          don't download the GeoIP databases
#   --skip-deps         don't install packages (you installed them yourself)
#   --build-only        stop after step 5: check, packages, build; no system changes
#   --check             machine check only; changes nothing, needs no sudo
#   -h, --help          this text
#
# Uninstall: pwdog-uninstall (or scripts/uninstall.sh); --purge removes
# config, logs and the pwdog user too.
#
# Test hooks (tests/test_install.py; leave unset): PWDOG_OS_RELEASE,
# PWDOG_KERNEL_RELEASE, PWDOG_MACHINE, PWDOG_RESOLV_FILES, and the --print-packages,
# --print-interface, --print-allow and --print-pm modes.

set -euo pipefail
umask 022

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OS_RELEASE="${PWDOG_OS_RELEASE:-/etc/os-release}"
KERNEL_RELEASE="${PWDOG_KERNEL_RELEASE:-$(uname -r)}"
MACHINE="${PWDOG_MACHINE:-$(uname -m)}"

LIBEXEC=/usr/local/libexec/pwdog
SERVICE_VENV=/opt/pwdog/venv
ETC=/etc/portwatchdog
GEOIP_SHARE=/usr/local/share/pwdog/geoip
UNIT=/etc/systemd/system/pwdog.service

IFACE=""
MODE="alert_only"
RECONFIGURE=0
CONFIG_AS_IS=""
GEOIP=1
DEPS=1
STOP_AFTER=""      # "" | check | build
PRINT=""

# --------------------------------------------------------------------------- output

if [[ -t 1 ]]; then B=$'\e[1m' G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' N=$'\e[0m'; else B="" G="" Y="" R="" N=""; fi
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %s[ok]%s   %s\n' "$G" "$N" "$*"; }
note() { printf '  %s[warn]%s %s\n' "$Y" "$N" "$*"; }
die()  { printf '\n%s[error]%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
FAILS=0
bad()  { printf '  %s[fail]%s %s\n' "$R" "$N" "$*"; FAILS=$((FAILS + 1)); }

usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'; }

# --------------------------------------------------------------------------- arguments

# Interface names become sysfs paths and command arguments: allow only what
# real names use (no "/", no leading "-", at most 15 characters = IFNAMSIZ-1).
IFACE_RE='^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$'

while (($#)); do
    case "$1" in
        --interface) IFACE="${2:-}"; shift ;;
        --interface=*) IFACE="${1#*=}" ;;
        --mode) MODE="${2:-}"; shift ;;
        --mode=*) MODE="${1#*=}" ;;
        --reconfigure) RECONFIGURE=1 ;;
        --config) CONFIG_AS_IS="${2:-}"; shift ;;
        --config=*) CONFIG_AS_IS="${1#*=}" ;;
        --no-geoip) GEOIP=0 ;;
        --skip-deps) DEPS=0 ;;
        --build-only) STOP_AFTER=build ;;
        --check) STOP_AFTER=check ;;
        --print-packages|--print-interface|--print-allow|--print-pm) PRINT="${1#--print-}" ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option '$1' (see --help)" ;;
    esac
    shift
done
[[ -z "$IFACE" || "$IFACE" =~ $IFACE_RE ]] || die "'$IFACE' is not a valid interface name"
[[ "$MODE" == alert_only || "$MODE" == enforce ]] || die "--mode must be alert_only or enforce"
if [[ -n "$CONFIG_AS_IS" ]]; then
    [[ -f "$CONFIG_AS_IS" ]] || die "--config $CONFIG_AS_IS: no such file"
    CONFIG_AS_IS="$(cd "$(dirname "$CONFIG_AS_IS")" && pwd)/$(basename "$CONFIG_AS_IS")"
fi

# --------------------------------------------------------------------------- distro

# version_ge A B: dotted version A >= B.
version_ge() {
    local -a a b
    local i
    IFS=. read -r -a a <<<"$1"
    IFS=. read -r -a b <<<"$2"
    for i in 0 1 2; do
        local x="${a[i]:-0}" y="${b[i]:-0}"
        x="${x%%[!0-9]*}" y="${y%%[!0-9]*}"
        (( ${x:-0} > ${y:-0} )) && return 0
        (( ${x:-0} < ${y:-0} )) && return 1
    done
    return 0
}

# os-release is a shell-syntax file, but we never `source` it: that would
# run whatever it contains. Read the three keys we need as plain text.
os_field() {
    [[ -r "$OS_RELEASE" ]] || return 0
    sed -n "s/^$1=//p" "$OS_RELEASE" | head -n1 | tr -d '"'"'"
}
OS_ID="$(os_field ID)"
OS_LIKE="$(os_field ID_LIKE)"
OS_NAME="$(os_field PRETTY_NAME)"

# Which package manager family: by ID first, then ID_LIKE (Linux Mint and
# Pop!_OS say ID_LIKE="ubuntu debian", Rocky says "rhel centos fedora").
package_manager() {
    local id
    for id in $OS_ID $OS_LIKE; do
        case "$id" in
            ubuntu|debian) echo apt; return ;;
            fedora|rhel|centos) echo dnf; return ;;
            arch) echo pacman; return ;;
            opensuse*|suse|sles) echo zypper; return ;;
        esac
    done
    echo unknown
}
PM="$(package_manager)"

# The packages, per family. Each one is here for a reason:
#   gcc, make, libc headers  build the loader (C, userspace)
#   clang, llvm              compile C to BPF bytecode (clang -target bpf)
#   bpftool                  vmlinux.h from the kernel's BTF; the BPF skeleton
#   libbpf (+ headers)       bpf_helpers.h for the kernel side; the loader library
#   libelf, zlib             libbpf reads the BPF object, an ELF file, through them
#   libcap tools             setcap: the loader's three file capabilities
#   pkg-config               report libbpf's version (we need >= 1.3 for TCX)
#   python3 + venv           the sensor; a private virtualenv for the service
#   iproute2                 `ip`: find the default-route card, gateway
#   curl, ca-certificates    the GeoIP download (HTTPS only)
packages() {
    case "$PM" in
        apt)
            echo "gcc make libc6-dev clang llvm libbpf-dev libelf-dev zlib1g-dev libcap2-bin"
            echo "pkg-config python3 python3-venv iproute2 curl ca-certificates"
            # Ubuntu ships bpftool in linux-tools (built per kernel); Debian as `bpftool`.
            if [[ " $OS_ID $OS_LIKE " == *" ubuntu "* ]]; then echo "linux-tools-common"; else echo "bpftool"; fi
            ;;
        dnf)
            echo "gcc make glibc-devel clang llvm libbpf-devel elfutils-libelf-devel zlib-devel"
            echo "libcap pkgconf-pkg-config python3 iproute curl ca-certificates bpftool"
            ;;
        pacman)
            echo "gcc make clang llvm libbpf libelf zlib libcap pkgconf python iproute2 curl"
            echo "ca-certificates bpf"
            ;;
        zypper)
            echo "gcc make glibc-devel clang llvm libbpf-devel libelf-devel zlib-devel libcap-progs"
            echo "pkg-config python3 iproute2 curl ca-certificates bpftool"
            ;;
    esac | tr '\n' ' ' | sed 's/ *$//'
}

# --------------------------------------------------------------------------- network facts

# The card that carries the default route: the one internet traffic, and so
# most scans, arrive on. `ip route get` asks the kernel's routing decision
# for an outside address; it sends nothing.
default_interface() {
    local dev
    dev="$(ip -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)"
    [[ -n "$dev" ]] || dev="$(ip -o -6 route get 2606:4700:4700::1111 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)"
    echo "$dev"
}

# Addresses that must never be blocked, written into the allowlist: the
# gateway(s) on the watched card and the DNS servers. The sensor protects
# them at run time too (gate.py); the allowlist entry makes it visible in
# the config and also covers an IPv6 gateway. Loopback resolvers
# (127.0.0.53 of systemd-resolved) are skipped: never seen on a NIC.
allow_entries() {
    local iface="$1" a
    {
        ip -4 route show default dev "$iface" 2>/dev/null | awk '$1 == "default" && $2 == "via" {print $3}'
        ip -6 route show default dev "$iface" 2>/dev/null | awk '$1 == "default" && $2 == "via" {print $3}'
        # shellcheck disable=SC2086  # a list of paths, split on purpose
        cat ${PWDOG_RESOLV_FILES:-/run/systemd/resolve/resolv.conf /etc/resolv.conf} 2>/dev/null | awk '$1 == "nameserver" {print $2}'
    } | while read -r a; do
        a="${a%%%*}"   # drop an IPv6 zone (fe80::1%eth0)
        [[ "$a" =~ ^[0-9A-Fa-f:.]+$ ]] || continue
        [[ "$a" == 127.* || "$a" == ::1 || "$a" == 0.0.0.0 ]] && continue
        if [[ "$a" == *:* ]]; then echo "$a/128"; else echo "$a/32"; fi
    done | awk '!seen[$0]++'
}

case "$PRINT" in
    pm) echo "$PM"; exit 0 ;;
    packages) [[ "$PM" != unknown ]] || exit 1; packages; echo; exit 0 ;;
    interface) default_interface; exit 0 ;;
    allow) allow_entries "${IFACE:-$(default_interface)}"; exit 0 ;;
esac

# --------------------------------------------------------------------------- who runs this

# The build runs as a normal user so the repo never fills with root-owned
# files; only the system steps use root. `sudo ./install.sh` is re-run as
# the user who typed it (their sudo ticket is still fresh, so no second
# password prompt).
if [[ $EUID -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != root && -z "$STOP_AFTER" ]]; then
    echo "install.sh: running the build as $SUDO_USER, not root (only system steps use sudo)"
    again=(--mode "$MODE")
    [[ -z "$IFACE" ]] || again+=(--interface "$IFACE")
    [[ -z "$CONFIG_AS_IS" ]] || again+=(--config "$CONFIG_AS_IS")
    ((RECONFIGURE == 0)) || again+=(--reconfigure)
    ((GEOIP)) || again+=(--no-geoip)
    ((DEPS)) || again+=(--skip-deps)
    exec sudo -u "$SUDO_USER" -H -- "$0" "${again[@]}"
fi
if [[ $EUID -eq 0 ]]; then
    SUDO=()
    INSTALLER_UID=""
else
    SUDO=(sudo)
    INSTALLER_UID="$(id -u)"
    if [[ "$STOP_AFTER" != check ]]; then
        command -v sudo >/dev/null || die "sudo is not installed: run this as root, or install sudo first"
    fi
fi
as_root() { "${SUDO[@]}" "$@"; }

# --------------------------------------------------------------------------- 1. machine check

step "1/8 Checking this machine"
echo "  system: ${OS_NAME:-unknown}, kernel $KERNEL_RELEASE, $MACHINE"

# CPU: the BPF program is compiled for this architecture's register layout.
case "$MACHINE" in
    x86_64|aarch64) ok "CPU $MACHINE" ;;
    *) bad "CPU $MACHINE: only x86_64 and aarch64 are supported" ;;
esac

# Kernel: 5.8 brought CAP_BPF (no root needed) and the BPF ring buffer (how
# events reach userspace). 6.6 brought TCX, which UDP scan detection uses.
KBASE="${KERNEL_RELEASE%%-*}"
UDP_OK=1
if ! version_ge "$KBASE" 5.8; then
    bad "kernel $KERNEL_RELEASE is older than 5.8 (no CAP_BPF, no BPF ring buffer)"
elif ! version_ge "$KBASE" 6.6; then
    UDP_OK=0
    note "kernel $KERNEL_RELEASE < 6.6: TCP detection works, UDP scan detection stays off (needs TCX)"
else
    ok "kernel $KERNEL_RELEASE"
fi

# BTF: the kernel's description of its own structs. The program is built
# against it once and relocated by the kernel at load (CO-RE).
if [[ -s /sys/kernel/btf/vmlinux ]]; then
    ok "BTF present (/sys/kernel/btf/vmlinux)"
else
    bad "no /sys/kernel/btf/vmlinux: this kernel was built without CONFIG_DEBUG_INFO_BTF (use your distro's stock kernel)"
fi

# systemd: the service, its capabilities and its sandbox are systemd features.
if [[ -d /run/systemd/system ]]; then
    ok "systemd is the init system"
elif [[ "$STOP_AFTER" == build || "$STOP_AFTER" == check ]]; then
    note "systemd is not running here: fine for --check/--build-only, the service needs it"
else
    bad "systemd is not running (containers and WSL usually lack it): the service needs it"
fi

# Lockdown "confidentiality" (some Secure Boot setups) forbids reading kernel
# memory from BPF, which the tracepoint program needs. "integrity" is fine.
if [[ -r /sys/kernel/security/lockdown ]] && grep -q '\[confidentiality\]' /sys/kernel/security/lockdown; then
    bad "kernel lockdown is 'confidentiality': BPF tracing is forbidden (boot with lockdown=integrity)"
fi

if command -v systemd-detect-virt >/dev/null && systemd-detect-virt --container --quiet; then
    note "this looks like a container: XDP must attach to a real card, prefer a VM or the host"
fi

# The card. Native XDP runs inside its driver; without driver support the
# kernel uses generic XDP: same detection, more CPU per packet.
NATIVE_XDP_DRIVERS=" vmxnet3 virtio_net veth ixgbe ixgbevf i40e ice igb igc mlx4_en mlx5_core bnxt_en ena tun hv_netvsc gve r8169 stmmac "
if [[ -z "$IFACE" && -z "$CONFIG_AS_IS" ]]; then
    if command -v ip >/dev/null; then IFACE="$(default_interface)"; fi
    if [[ -n "$IFACE" ]]; then
        ok "watching $IFACE (it carries the default route; --interface to choose another)"
    elif command -v ip >/dev/null; then
        bad "no default route, so no card to pick: pass --interface <card> (list them: ip -br link)"
    else
        note "\`ip\` is not installed yet; the card is picked after the packages step"
    fi
fi
check_iface() {
    local iface="$1" driver=""
    [[ "$iface" =~ $IFACE_RE ]] || { bad "'$iface' is not a valid interface name"; return; }
    [[ -e "/sys/class/net/$iface" ]] || { bad "interface $iface does not exist (ip -br link lists them)"; return; }
    [[ "$iface" != lo ]] || { bad "lo is loopback: pick the card traffic arrives on"; return; }
    if [[ -e "/sys/class/net/$iface/device/driver" ]]; then
        driver="$(basename "$(readlink -f "/sys/class/net/$iface/device/driver")")"
    elif command -v ip >/dev/null; then
        # Virtual cards (veth, tun) have no device/ in sysfs; ip -d names their kind.
        driver="$(ip -d -o link show dev "$iface" 2>/dev/null | grep -oE ' (veth|tun|virtio_net) ' | head -n1 | tr -d ' ')"
    fi
    if [[ -z "$driver" ]]; then
        note "$iface: driver unknown, XDP may run in generic mode"
    elif [[ "$NATIVE_XDP_DRIVERS" == *" $driver "* ]]; then
        ok "$iface driver $driver: native XDP"
    else
        note "$iface driver $driver: generic XDP (works; costs more CPU per packet)"
    fi
}
if [[ -n "$CONFIG_AS_IS" ]]; then
    # The given config names its card: check it now, not after the install
    # when the service would fail to start ("no interface ens160").
    IFACE="$(sed -n 's/^ *"interface": *"\([^"]*\)".*/\1/p' "$CONFIG_AS_IS" | head -n1)"
    [[ -n "$IFACE" ]] || bad "$CONFIG_AS_IS has no \"interface\""
fi
[[ -z "$IFACE" ]] || check_iface "$IFACE"

((FAILS == 0)) || die "stopping before any change: fix the [fail] lines above (nothing was changed)"

# --------------------------------------------------------------------------- 2. packages

step "2/8 Installing packages"
if [[ "$STOP_AFTER" == check ]]; then
    if [[ "$PM" == unknown ]]; then
        note "unknown distro: install the toolchain yourself (docs/INSTALL.md) and use --skip-deps"
    else
        echo "  would install with $PM: $(packages)"
    fi
elif ((DEPS == 0)); then
    echo "  skipped (--skip-deps)"
elif [[ "$PM" == unknown ]]; then
    die "don't know this distro's package manager (ID=$OS_ID). Install the packages in docs/INSTALL.md, then re-run with --skip-deps"
else
    read -r -a PKGS <<<"$(packages)"
    echo "  $PM: ${PKGS[*]}"
    case "$PM" in
        apt)
            as_root env DEBIAN_FRONTEND=noninteractive apt-get update -q
            as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${PKGS[@]}"
            if [[ " $OS_ID $OS_LIKE " == *" ubuntu "* ]]; then
                # bpftool for exactly this kernel; cloud and HWE kernels have
                # their own flavours, so fall back to the generic one.
                as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "linux-tools-$KERNEL_RELEASE" 2>/dev/null \
                    || as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q linux-tools-generic \
                    || note "no linux-tools package for this kernel; will look for any bpftool"
            fi
            ;;
        dnf) as_root dnf install -y "${PKGS[@]}" ;;
        # Arch does not support partial upgrades: -Syu updates the system with them.
        pacman) as_root pacman -Syu --needed --noconfirm "${PKGS[@]}" ;;
        zypper) as_root zypper --non-interactive install --no-recommends "${PKGS[@]}" ;;
    esac
    ok "packages installed"
fi

# --------------------------------------------------------------------------- 3. toolchain

step "3/8 Checking the toolchain"
# bpftool: on Ubuntu /usr/sbin/bpftool is a wrapper that runs the copy made
# for the running kernel and fails if that one is missing. Any recent
# bpftool can read BTF and write a skeleton, so use the first that runs.
BPFTOOL=""
mapfile -t TOOLS_DIRS < <(find /usr/lib -maxdepth 2 -path '/usr/lib/linux-tools*/bpftool' 2>/dev/null | sort -rV)
for cand in bpftool /usr/sbin/bpftool "${TOOLS_DIRS[@]}"; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" version >/dev/null 2>&1; then BPFTOOL="$(command -v "$cand")"; break; fi
done
if [[ -n "$BPFTOOL" ]]; then ok "bpftool $("$BPFTOOL" version | head -n1 | awk '{print $2}') ($BPFTOOL)"; else bad "bpftool: none that runs"; fi

if command -v clang >/dev/null; then
    CLANG_V="$(clang --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
    if version_ge "$CLANG_V" 14; then ok "clang $CLANG_V"; else bad "clang $CLANG_V is older than 14"; fi
else
    bad "clang not installed"
fi
have() {  # have CMD LABEL MISSING-MESSAGE
    if command -v "$1" >/dev/null || [[ -x "/usr/sbin/$1" || -x "/sbin/$1" ]]; then ok "$2"; else bad "$3"; fi
}
have cc "C compiler (cc)" "no C compiler (cc)"
have make make "make not installed"

LIBBPF_V="$(pkg-config --modversion libbpf 2>/dev/null || true)"
if [[ -z "$LIBBPF_V" ]]; then
    bad "libbpf development files not found (pkg-config libbpf)"
elif version_ge "$LIBBPF_V" 1.3; then
    ok "libbpf $LIBBPF_V"
else
    bad "libbpf $LIBBPF_V is older than 1.3 (the loader needs TCX attach)"
fi

PYTHON=""
for cand in python3 python3.13 python3.12; do
    p="$(command -v "$cand" 2>/dev/null || true)"
    [[ -n "$p" ]] || continue
    if "$p" -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 12))' 2>/dev/null; then PYTHON="$p"; break; fi
done
if [[ -n "$PYTHON" ]]; then
    ok "python $("$PYTHON" -c 'import platform; print(platform.python_version())') ($PYTHON)"
else
    bad "no Python >= 3.12 with venv and ensurepip (Ubuntu: python3-venv)"
fi
have setcap setcap "setcap not installed (libcap tools)"
have ip "ip (iproute2)" "ip not installed (iproute2)"

if [[ "$STOP_AFTER" == check ]]; then
    if ((FAILS)); then
        echo; echo "machine check: the machine is fine; $FAILS tool(s) missing, which the installer adds."
    else
        echo; echo "machine check: everything is ready. Install with: ./scripts/install.sh"
    fi
    exit 0
fi
((FAILS == 0)) || die "toolchain incomplete (see [fail] above)"

# The card, if `ip` arrived only with the packages.
if [[ -z "$IFACE" && -z "$CONFIG_AS_IS" ]]; then
    IFACE="$(default_interface)"
    [[ -n "$IFACE" ]] || die "no default route, so no card to pick: pass --interface <card>"
    check_iface "$IFACE"
    ((FAILS == 0)) || die "interface check failed"
fi

# --------------------------------------------------------------------------- 4. build

step "4/8 Building (as $(id -un), in $REPO)"
cd "$REPO"
# A build venv inside the repo: pip can build the wheel without touching
# the system Python (Debian/Ubuntu forbid that: "externally managed").
if [[ ! -x .venv/bin/python ]]; then
    "$PYTHON" -m venv .venv
fi
.venv/bin/python -m pip install --quiet --upgrade pip
rm -rf build/wheels
.venv/bin/python -m pip wheel --quiet --wheel-dir build/wheels .
ok "Python wheels in build/wheels ($(find build/wheels -name '*.whl' | wc -l) files)"
make --no-print-directory bpf BPFTOOL="$BPFTOOL"
ok "XDP program and loader: build/bpf/pwdog-loader"

# --------------------------------------------------------------------------- 5. GeoIP

step "5/8 GeoIP databases (offline, optional)"
# DB-IP Lite, CC BY 4.0. Downloaded once, read locally: attacker addresses
# are never sent anywhere to look them up (v1 sent them to ipinfo.io).
if ls geoip/*.mmdb >/dev/null 2>&1; then
    ok "already in geoip/: $(find geoip -maxdepth 1 -name '*.mmdb' -printf '%f ')"
elif ((GEOIP == 0)); then
    echo "  skipped (--no-geoip); later: make install-geoip"
elif scripts/fetch_geoip.sh geoip; then
    ok "downloaded to geoip/"
else
    note "download failed (offline or db-ip.com unreachable). Everything works without it except"
    note "country/ASN in profiles. Add it any time with: make install-geoip"
fi

if [[ "$STOP_AFTER" == build ]]; then
    echo; echo "build done (--build-only). Install with: ./scripts/install.sh"
    exit 0
fi

# --------------------------------------------------------------------------- 6. config

step "6/8 Configuration"
mkdir -p build
# service_config.py validates with the sensor's own config loader, straight
# from src/ (the build venv has pip only; the package itself is in the wheel).
cfgpy() { PYTHONPATH="$REPO/src" .venv/bin/python scripts/service_config.py "$@"; }
CFG_ARGS=()
[[ -z "$INSTALLER_UID" ]] || CFG_ARGS+=(--admin-uid "$INSTALLER_UID")
if [[ -n "$CONFIG_AS_IS" ]]; then
    cfgpy "$CONFIG_AS_IS" "${CFG_ARGS[@]}" > build/service-config.json
else
    mapfile -t ALLOW < <(allow_entries "$IFACE")
    for a in "${ALLOW[@]}"; do CFG_ARGS+=(--allow "$a"); done
    cfgpy config/config.json "${CFG_ARGS[@]}" \
        --interface "$IFACE" --mode "$MODE" --clear-allowlist > build/service-config.json
fi
ok "generated and validated: interface $(.venv/bin/python -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c["interface"], "mode", c["mode"], "allowlist", " ".join(c["allowlist"]) or "(empty)")' build/service-config.json)"

INSTALL_CONFIG=1
if as_root test -e "$ETC/config.json"; then
    if ((RECONFIGURE)); then
        BACKUP="$ETC/config.json.bak-$(date +%Y%m%d-%H%M%S)"
        as_root cp -p "$ETC/config.json" "$BACKUP"
        ok "old config saved as $BACKUP"
    else
        INSTALL_CONFIG=0
        ok "keeping your existing $ETC/config.json (--reconfigure replaces it)"
    fi
fi

# --------------------------------------------------------------------------- 7. system install

step "7/8 Installing system files (sudo)"
NOLOGIN="$(for p in /usr/sbin/nologin /sbin/nologin /usr/bin/nologin; do [[ -x $p ]] && { echo "$p"; break; }; done)"
SETCAP="$(command -v setcap || echo /usr/sbin/setcap)"

# A system account with no shell and no home: the service runs as it.
getent group pwdog >/dev/null || as_root groupadd --system pwdog
id pwdog >/dev/null 2>&1 || as_root useradd --system --gid pwdog --no-create-home \
    --home-dir /var/lib/pwdog --shell "${NOLOGIN:-/bin/false}" pwdog
ok "system user and group pwdog"
if [[ -n "$INSTALLER_UID" ]]; then
    as_root usermod --append --groups pwdog "$(id -un)"
    ok "$(id -un) added to group pwdog (reads logs, uses the pwdog command)"
fi

# The loader: root-owned, runnable only by root and group pwdog, holding
# exactly the three capabilities it needs to attach the programs.
as_root install -d -o root -g root -m 0755 "$LIBEXEC"
as_root install -o root -g pwdog -m 0750 build/bpf/pwdog-loader "$LIBEXEC/pwdog-loader"
as_root "$SETCAP" cap_bpf,cap_net_admin,cap_perfmon=ep "$LIBEXEC/pwdog-loader"
ok "loader $LIBEXEC/pwdog-loader with cap_bpf,cap_net_admin,cap_perfmon"

# The service's own Python, separate from the system's and from the repo:
# installed only from the wheels just built (--no-index: no network).
as_root "$PYTHON" -m venv --clear "$SERVICE_VENV"
as_root "$SERVICE_VENV/bin/pip" install --quiet --no-index --find-links build/wheels pwdog
as_root ln -s -f "$SERVICE_VENV/bin/pwdog" /usr/local/bin/pwdog
ok "pwdog in $SERVICE_VENV, command /usr/local/bin/pwdog"

as_root install -d -o root -g pwdog -m 0750 "$ETC"
if ((INSTALL_CONFIG)); then
    as_root install -o root -g pwdog -m 0640 build/service-config.json "$ETC/config.json"
    ok "config $ETC/config.json (root:pwdog 0640)"
fi

as_root install -d -o root -g pwdog -m 0750 "$GEOIP_SHARE"
for db in geoip/*.mmdb; do
    [[ -e "$db" ]] && as_root install -o root -g pwdog -m 0640 "$db" "$GEOIP_SHARE/"
done

as_root install -o root -g root -m 0644 systemd/pwdog.service "$UNIT"
as_root install -o root -g root -m 0755 scripts/uninstall.sh /usr/local/sbin/pwdog-uninstall
ok "systemd unit $UNIT, uninstaller /usr/local/sbin/pwdog-uninstall"

# --------------------------------------------------------------------------- 8. start

step "8/8 Starting the service"
as_root systemctl daemon-reload
as_root systemctl enable --quiet pwdog.service
# restart, not start: on a re-install the running sensor must load the new code
as_root systemctl restart pwdog.service

STATUS=""
for _ in $(seq 1 20); do
    sleep 1
    if ! as_root systemctl is-active --quiet pwdog.service; then continue; fi
    if STATUS="$(as_root /usr/local/bin/pwdog --config "$ETC/config.json" status 2>/dev/null)"; then break; fi
    STATUS=""
done
if [[ -z "$STATUS" ]]; then
    as_root journalctl -u pwdog.service -n 30 --no-pager >&2 || true
    die "the service did not come up (its log is above). Fix and re-run, or: sudo journalctl -u pwdog -e"
fi
printf '%s\n' "$STATUS" | sed 's/^/  /' # indent
ok "PortWatchdog is running"

cat <<EOF

${B}Done.${N} PortWatchdog watches ${IFACE:-the configured card} and starts at every boot.

  pwdog status          what it is doing
  pwdog logs tail       newest events      (pwdog help: every command)
  sudo journalctl -u pwdog -f              follow its output live

EOF
if [[ -n "$INSTALLER_UID" ]]; then
    echo "  You were added to the pwdog group: log out and back in once so plain"
    echo "  'pwdog status' works. Until then: sg pwdog -c 'pwdog status'"
    echo
fi
echo "  Config: $ETC/config.json (then: sudo systemctl reload pwdog)"
((UDP_OK)) || echo "  Note: kernel < 6.6, UDP scan detection is off."
echo "  Remove: sudo pwdog-uninstall   (add --purge to delete config, logs and the pwdog user)"
