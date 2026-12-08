#!/usr/bin/env bash
# verify_env.sh: check that this machine can build and run PortWatchdog v2.
#
# Usage:  scripts/verify_env.sh [INTERFACE]
#         make verify [IFACE=ens37]
#
# Every check prints one line: [PASS], [WARN] or [FAIL], then a "fix:" hint
# when something is wrong. Exit status is 1 if any check FAILed, else 0.
# WARN means "works, but not the way we designed for" (e.g. generic XDP).
#
# This script only READS system state. It never needs sudo and never
# changes anything, so it is safe to run on any machine.
#
# Test hooks (used by tests/test_verify_env.py; leave unset in normal use):
#   PWDOG_KERNEL_RELEASE  pretend `uname -r` printed this
#   PWDOG_BTF_PATH        where to look for kernel BTF   (default /sys/kernel/btf/vmlinux)
#   PWDOG_SYSFS_NET       where network devices live     (default /sys/class/net)
#   PWDOG_INCLUDE_DIR     where libbpf headers live      (default /usr/include)
#   PWDOG_BPF_JIT_PATH    the JIT switch                 (default /proc/sys/net/core/bpf_jit_enable)
#   PWDOG_LAB_PREFIX      lab subnet prefix for autodetect (default 10.10.10.)

set -uo pipefail   # no -e: a failing check must not abort the remaining checks

KERNEL_RELEASE="${PWDOG_KERNEL_RELEASE:-$(uname -r)}"
BTF_PATH="${PWDOG_BTF_PATH:-/sys/kernel/btf/vmlinux}"
SYSFS_NET="${PWDOG_SYSFS_NET:-/sys/class/net}"
INCLUDE_DIR="${PWDOG_INCLUDE_DIR:-/usr/include}"
BPF_JIT_PATH="${PWDOG_BPF_JIT_PATH:-/proc/sys/net/core/bpf_jit_enable}"
LAB_PREFIX="${PWDOG_LAB_PREFIX:-10.10.10.}"
IFACE="${1:-${IFACE:-}}"

fails=0
warns=0

pass() { printf '[PASS] %-10s %s\n' "$1" "$2"; }
warn() { printf '[WARN] %-10s %s\n' "$1" "$2"; warns=$((warns + 1)); [[ -n "${3:-}" ]] && printf '       fix: %s\n' "$3"; return 0; }
fail() { printf '[FAIL] %-10s %s\n' "$1" "$2"; fails=$((fails + 1)); [[ -n "${3:-}" ]] && printf '       fix: %s\n' "$3"; return 0; }

# version_ge A B: true if dotted version A >= B (numeric compare per field).
version_ge() {
    local -a a b
    local i
    IFS=. read -r -a a <<<"$1"
    IFS=. read -r -a b <<<"$2"
    for i in 0 1 2; do
        local x="${a[i]:-0}" y="${b[i]:-0}"
        (( x > y )) && return 0
        (( x < y )) && return 1
    done
    return 0
}

# --- 1. Kernel version ------------------------------------------------------
# 5.8 is the floor: it added CAP_BPF (so we can drop root) and the BPF ring
# buffer (how the XDP program hands events to Python). 6.6 is the target:
# that's when vmxnet3, the lab NIC's driver, gained native XDP.
check_kernel() {
    local base="${KERNEL_RELEASE%%-*}"         # 6.8.0-49-generic -> 6.8.0
    if ! [[ "$base" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
        fail kernel "cannot parse kernel release '$KERNEL_RELEASE'"
    elif ! version_ge "$base" 5.8; then
        fail kernel "$KERNEL_RELEASE is older than 5.8 (no CAP_BPF, no BPF ring buffer)" \
             "use Ubuntu 24.04 (kernel 6.8)"
    elif ! version_ge "$base" 6.6; then
        warn kernel "$KERNEL_RELEASE works, but vmxnet3 has no native XDP before 6.6" \
             "sudo apt full-upgrade, or reinstall from the Ubuntu 24.04 ISO"
    else
        pass kernel "$KERNEL_RELEASE (>= 6.6: vmxnet3 native XDP available)"
    fi
    KERNEL_BASE="$base"
}

# --- 2. BTF ------------------------------------------------------------------
# BTF is the kernel describing its own structs. With it, one compiled BPF
# object relocates itself onto any kernel at load time (CO-RE). Without it we
# would need kernel headers and a rebuild per kernel; our toolchain assumes it.
check_btf() {
    if [[ -s "$BTF_PATH" ]]; then
        local size
        size=$(stat -c %s "$BTF_PATH" 2>/dev/null || echo "?")
        pass btf "$BTF_PATH present ($size bytes): CO-RE builds will work"
    else
        fail btf "$BTF_PATH missing or empty: kernel built without CONFIG_DEBUG_INFO_BTF" \
             "use a stock Ubuntu 24.04 kernel; record this in notes/env-report.txt, it changes the toolchain"
    fi
}

# --- 3. Lab interface and its driver ----------------------------------------
# XDP runs inside the NIC driver. Native mode needs driver support; otherwise
# the kernel falls back to generic XDP, which runs after the packet buffer is
# already allocated and loses most of the speed advantage.
NATIVE_XDP_DRIVERS="vmxnet3 virtio_net veth ixgbe ixgbevf i40e ice igb igc mlx4_en mlx5_core bnxt_en ena tun"

find_lab_iface() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -o -4 addr show 2>/dev/null | awk -v p="$LAB_PREFIX" 'index($4, p) == 1 {print $2; exit}'
}

check_iface() {
    if [[ -z "$IFACE" ]]; then
        IFACE="$(find_lab_iface || true)"
        if [[ -z "$IFACE" ]]; then
            warn nic "no interface given and none holds a ${LAB_PREFIX}x address" \
                 "make verify IFACE=<card>   (find it with: ip -br addr)"
            return
        fi
    fi
    # Interface names come from the command line and become a path under
    # /sys/class/net and an ethtool argument. Allow only what real card names
    # use: no "/" (path traversal like ../../etc), no leading "-" (would be
    # read as an option), at most 15 chars (the kernel's IFNAMSIZ - 1).
    if ! [[ "$IFACE" =~ ^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$ ]]; then
        fail nic "'$IFACE' is not a valid interface name"
        return
    fi
    if [[ ! -e "$SYSFS_NET/$IFACE" ]]; then
        fail nic "interface $IFACE does not exist" "ip -br addr lists the real names"
        return
    fi
    local driver=""
    if [[ -e "$SYSFS_NET/$IFACE/device/driver" ]]; then
        driver="$(basename "$(readlink -f "$SYSFS_NET/$IFACE/device/driver")")"
    elif command -v ethtool >/dev/null 2>&1; then
        driver="$(ethtool -i "$IFACE" 2>/dev/null | awk '/^driver:/ {print $2}')"
    fi
    # Catch the easy mistake of checking the NAT card instead of the lab card.
    if command -v ip >/dev/null 2>&1; then
        local addrs
        addrs="$(ip -o -4 addr show dev "$IFACE" 2>/dev/null | awk '{print $4}')"
        if [[ -n "$addrs" && "$addrs" != *"$LAB_PREFIX"* ]]; then
            warn lab "$IFACE has ${addrs//$'\n'/ }, not a ${LAB_PREFIX}x address: is this the lab card?" \
                 "ip -br addr; pass the card that holds ${LAB_PREFIX}10"
        fi
    fi
    if [[ -z "$driver" ]]; then
        warn nic "$IFACE: could not read its driver" "sudo apt install -y ethtool; ethtool -i $IFACE"
        return
    fi
    if [[ "$driver" == "vmxnet3" ]] && ! version_ge "${KERNEL_BASE:-0}" 6.6; then
        warn nic "$IFACE driver vmxnet3, but kernel < 6.6: generic XDP only"
    elif [[ " $NATIVE_XDP_DRIVERS " == *" $driver "* ]]; then
        pass nic "$IFACE driver $driver: native XDP"
    elif [[ "$driver" == e1000 || "$driver" == e1000e ]]; then
        warn nic "$IFACE driver $driver: no native XDP, generic mode only" \
             "power off, set ethernet1.virtualDev = \"vmxnet3\" in the .vmx (docs/SETUP.md)"
    else
        warn nic "$IFACE driver $driver: not on our native-XDP list, expect generic mode"
    fi
}

# --- 4. Build toolchain -------------------------------------------------------
# clang compiles C to BPF bytecode (gcc's BPF backend is too new to rely on);
# llvm-strip removes debug sections we don't ship; bpftool generates
# vmlinux.h from BTF and lets us inspect loaded programs and maps; libbpf
# headers give the helper declarations (bpf_helpers.h) the kernel side needs.
check_tool() {   # name, min-major (0 = any), apt package
    local name="$1" min="$2" pkg="$3"
    if ! command -v "$name" >/dev/null 2>&1; then
        fail "$name" "not installed" "sudo apt install -y $pkg"
        return
    fi
    local out
    if ! out="$("$name" --version 2>&1)"; then
        fail "$name" "installed but does not run: $(head -n1 <<<"$out")" "sudo apt install -y $pkg"
        return
    fi
    local ver
    ver="$(grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' <<<"$out" | head -n1)"
    if (( min > 0 )) && ! version_ge "${ver:-0}" "$min"; then
        fail "$name" "version ${ver:-unknown} is older than $min" "sudo apt install -y $pkg"
    else
        pass "$name" "${ver:-version unknown}"
    fi
}

check_bpftool() {
    # On Ubuntu, /usr/sbin/bpftool is a wrapper that execs the copy shipped
    # for the running kernel; if that package is missing it prints a warning
    # and exits non-zero. So "is it on PATH" is not enough: it must run.
    if ! command -v bpftool >/dev/null 2>&1; then
        fail bpftool "not installed" "sudo apt install -y linux-tools-common linux-tools-\$(uname -r)"
        return
    fi
    local out
    if out="$(bpftool version 2>&1)"; then
        pass bpftool "$(head -n1 <<<"$out")"
    else
        fail bpftool "wrapper present, kernel-specific binary missing" \
             "sudo apt install -y linux-tools-\$(uname -r)"
    fi
}

check_libbpf() {
    if [[ -f "$INCLUDE_DIR/bpf/bpf_helpers.h" ]]; then
        pass libbpf "headers in $INCLUDE_DIR/bpf"
    else
        fail libbpf "$INCLUDE_DIR/bpf/bpf_helpers.h not found" "sudo apt install -y libbpf-dev"
    fi
}

# --- 5. Runtime environment ---------------------------------------------------
check_jit() {
    # Interpreted BPF is slow and has a history of Spectre gadgets; the JIT
    # compiles programs to native code. 1 = on, 2 = on with debug output.
    local v
    v="$(cat "$BPF_JIT_PATH" 2>/dev/null || true)"
    case "$v" in
        1|2) pass bpf-jit "enabled ($v)" ;;
        "")  warn bpf-jit "cannot read $BPF_JIT_PATH" ;;
        *)   warn bpf-jit "disabled ($v): programs will be interpreted" \
                  "sudo sysctl net.core.bpf_jit_enable=1" ;;
    esac
}

check_python() {
    if ! command -v python3 >/dev/null 2>&1; then
        fail python "python3 not installed" "sudo apt install -y python3 python3-venv"
        return
    fi
    local ver
    ver="$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
    if version_ge "$ver" 3.12; then
        pass python "$ver"
    else
        fail python "$ver is older than 3.12" "use Ubuntu 24.04's python3"
    fi
    if [[ -z "${VIRTUAL_ENV:-}" && -x .venv/bin/python ]]; then
        pass venv ".venv present (make targets use it directly)"
    elif [[ -z "${VIRTUAL_ENV:-}" ]]; then
        warn venv "no virtual environment active" "source .venv/bin/activate   (or: make install)"
    else
        pass venv "$VIRTUAL_ENV"
    fi
}

check_setcap() {
    # Phase 1 runs the sensor with file/ambient capabilities instead of root.
    if command -v setcap >/dev/null 2>&1 && command -v getcap >/dev/null 2>&1; then
        pass setcap "setcap/getcap available"
    else
        warn setcap "setcap/getcap missing (needed when we drop root)" "sudo apt install -y libcap2-bin"
    fi
}

echo "PortWatchdog environment check"
echo "------------------------------"
check_kernel
check_btf
check_iface
check_tool clang 14 clang
check_tool llvm-strip 0 llvm
check_bpftool
check_libbpf
check_jit
check_python
check_setcap
echo "------------------------------"
echo "summary: $fails failed, $warns warnings"
(( fails == 0 ))
