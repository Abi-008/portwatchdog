#!/usr/bin/env bash
# Prove each layer of the service's network lockdown on its own (ADR-0023).
#
# Runs the same small probe three times as the `pwdog` user with the
# service's Python, each time in a throwaway systemd unit:
#   baseline:  no restriction       -> the probe must connect (else the test proves nothing)
#   layer 1:   RestrictAddressFamilies=AF_UNIX AF_NETLINK -> socket() refused
#   layer 2:   IPAddressDeny=any    -> socket() works, connect() refused
# then shows the installed unit's settings and the running sensor's own report.
#
# Usage: sudo scripts/check_sandbox.sh [host] [port]   (default: Kali's SSH, 10.10.10.20 22)
# The probe makes one TCP handshake to host:port and sends no data.
set -euo pipefail

HOST="${1:-10.10.10.20}"
PORT="${2:-22}"
PY=/opt/pwdog/venv/bin/python

if [[ $EUID -ne 0 ]]; then
    echo "run with sudo: it starts short-lived system units as the pwdog user" >&2
    exit 2
fi
if [[ ! -x $PY ]]; then
    echo "$PY not found: run make install-service first" >&2
    exit 2
fi

PROBE='
import errno, socket, sys
name = lambda e: errno.errorcode.get(e.errno, str(e)) if e.errno else str(e)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError as e:
    print("socket() refused:", name(e)); sys.exit(0)
s.settimeout(3)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("CONNECTED")
except OSError as e:
    print("connect() refused:", name(e))
'

probe() {  # probe <label> [systemd-run -p options...]
    local label=$1
    shift
    local out
    out=$(systemd-run --quiet --wait --pipe --collect -p User=pwdog -p Group=pwdog "$@" \
        "$PY" -c "$PROBE" "$HOST" "$PORT" 2>&1) || true
    printf '%-10s %s\n' "$label" "$out"
    RESULT=$out
}

echo "probe target: $HOST:$PORT (one TCP handshake, no data)"
probe baseline
if [[ $RESULT != CONNECTED ]]; then
    echo "baseline could not connect, so the layers below prove nothing; pick a reachable host:port" >&2
    exit 1
fi
fail=0
probe "layer 1" -p "RestrictAddressFamilies=AF_UNIX AF_NETLINK"
[[ $RESULT == "socket() refused: EAFNOSUPPORT" ]] || fail=1
probe "layer 2" -p "IPAddressDeny=any"
[[ $RESULT == "connect() refused: EPERM" ]] || fail=1

echo
echo "installed unit:"
systemctl show pwdog.service -p RestrictAddressFamilies -p IPAddressDeny -p PrivateNetwork | sed 's/^/  /'
echo "running sensor reports:"
journalctl -u pwdog.service -o cat --since -1d | grep '"event":"started"' | tail -1 \
    | grep -o '"ip_sockets_refused":[a-z]*' | sed 's/^/  /' || echo "  (no started event since yesterday)"

if [[ $fail -ne 0 ]]; then
    echo "FAIL: a layer did not block as expected" >&2
    exit 1
fi
echo "PASS: each layer blocks egress on its own"
