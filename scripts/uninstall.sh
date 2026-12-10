#!/usr/bin/env bash
# uninstall.sh: remove PortWatchdog from this machine.
#
#   sudo pwdog-uninstall              (installed copy; or scripts/uninstall.sh from the repo)
#   sudo pwdog-uninstall --purge      also delete config, logs, state and the pwdog user
#   pwdog-uninstall --dry-run         print what would be removed, change nothing
#
# Default (no --purge) keeps what you may still want: /etc/portwatchdog
# (your tuned config), /var/log/pwdog (the hash-chained event log: evidence)
# and the pwdog user, so a later re-install picks up where it left off.
#
# Stopping the service is what removes the XDP program from the card: the
# programs live only as long as the loader holds their file descriptors, so
# there is nothing left attached to clean up afterwards. The script checks.

set -euo pipefail

PURGE=0
DRY=0
while (($#)); do
    case "$1" in
        --purge) PURGE=1 ;;
        --dry-run) DRY=1 ;;
        -h|--help) sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "uninstall: unknown option '$1' (see --help)" >&2; exit 1 ;;
    esac
    shift
done

if ((DRY == 0)) && [[ $EUID -ne 0 ]]; then
    if ((PURGE)); then exec sudo -- "$0" --purge; else exec sudo -- "$0"; fi
fi

run() {  # run CMD...: do it, or with --dry-run just say it
    if ((DRY)); then printf 'would run: %s\n' "$*"; else "$@"; fi
}
gone() { ((DRY)) || echo "removed: $*"; }

IFACE=""
if [[ -r /etc/portwatchdog/config.json ]]; then
    IFACE="$(sed -n 's/^ *"interface": *"\([A-Za-z0-9_.:-]*\)".*/\1/p' /etc/portwatchdog/config.json | head -n1)"
fi

if [[ -e /etc/systemd/system/pwdog.service ]] || systemctl list-unit-files pwdog.service >/dev/null 2>&1; then
    run systemctl disable --now pwdog.service 2>/dev/null || true
fi
for f in /etc/systemd/system/pwdog.service /usr/local/bin/pwdog /usr/local/sbin/pwdog-uninstall; do
    if [[ -e "$f" || -L "$f" ]]; then run rm -f "$f"; gone "$f"; fi
done
run systemctl daemon-reload 2>/dev/null || true
for d in /opt/pwdog /usr/local/libexec/pwdog /usr/local/share/pwdog; do
    if [[ -e "$d" ]]; then run rm -rf "$d"; gone "$d"; fi
done

# The desktop notifier is a per-user unit (make install-notifier).
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != root ]]; then
    home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    unit="$home/.config/systemd/user/pwdog-notifier.service"
    if [[ -e "$unit" ]]; then
        run sudo -u "$SUDO_USER" XDG_RUNTIME_DIR="/run/user/$(id -u "$SUDO_USER")" \
            systemctl --user disable --now pwdog-notifier.service 2>/dev/null || true
        run rm -f "$unit"; gone "$unit"
    fi
fi

if ((PURGE)); then
    for d in /etc/portwatchdog /var/log/pwdog /var/lib/pwdog /run/pwdog; do
        if [[ -e "$d" ]]; then run rm -rf "$d"; gone "$d"; fi
    done
    # (userdel complains the group still has members; groupdel removes it next)
    if id pwdog >/dev/null 2>&1; then run userdel pwdog 2>/dev/null; gone "user pwdog"; fi
    if getent group pwdog >/dev/null; then run groupdel pwdog; gone "group pwdog"; fi
else
    echo "kept: /etc/portwatchdog (config), /var/log/pwdog (event log), user pwdog  (--purge removes them)"
fi

# Proof: nothing of ours is left attached to the card.
if ((DRY == 0)) && [[ -n "$IFACE" ]] && command -v ip >/dev/null; then
    if ip link show dev "$IFACE" 2>/dev/null | grep -q 'prog/xdp'; then
        echo "warning: an XDP program is still attached to $IFACE (another tool's?): ip link show dev $IFACE" >&2
    else
        echo "checked: no XDP program attached to $IFACE"
    fi
fi
((DRY)) || echo "PortWatchdog is uninstalled. The source folder (your git clone) is untouched."
