"""`python -m pwdog.ctl`: talk to the running sensor over its control socket (Phase 8).

    python -m pwdog.ctl status              what the sensor is doing right now
    python -m pwdog.ctl top [-n 10]         highest-risk sources, live
    python -m pwdog.ctl profile 10.10.10.20 one source's full profile, live
    python -m pwdog.ctl reload              re-read the config (admin)
    python -m pwdog.ctl blocks              active blocks, time left
    python -m pwdog.ctl block 10.10.10.20 [--ttl 600]   (admin, enforce mode)
    python -m pwdog.ctl unblock 10.10.10.20 | --all     (admin)
    python -m pwdog.ctl resume              re-arm automatic blocking after a pause (admin)
    python -m pwdog.ctl ping

The socket path comes from the config (`control.socket`), or --socket.
Add --json for the raw reply. Exit status: 0 ok, 1 refused or failed,
2 no sensor running.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from pwdog.config_manager import ConfigError, ControlConfig, load_config
from pwdog.control import request


def _status(d: dict[str, Any]) -> str:
    lines = [
        f"PortWatchdog {d['version']}  up {int(d['uptime'])}s  mode {d['mode']}",
        f"interface {d['interface']} ({d['xdp_mode']} XDP)  local {', '.join(d['local'])}",
        f"packets {d['packets']}  flows {d['flows']}  alerts {d['alerts']}  "
        f"profiles {d['profiles']} ({d['high_risk']} high risk)",
        f"geoip {d['geoip'] or 'off'}  log errors {d['log_errors']}  "
        f"control refusals {d['control_refused']}",
    ]
    if "egress" in d:  # ADR-0024; older sensors don't report it
        lines.append(
            f"udp: {d.get('udp_datagrams', 0)} datagrams  "
            f"{d.get('udp_unreachables', 0)} port-unreachables sent"
            if d["egress"] == "tcx"
            else "udp: detection OFF (egress program not attached; see the loader's log)"
        )
    if "ip_sockets_refused" in d:  # ADR-0023; older sensors don't report it
        lines.append(
            "network sandbox: IP sockets refused (no egress possible)"
            if d["ip_sockets_refused"]
            else "network sandbox: off (IP sockets allowed; normal when run by hand)"
        )
    enf = d.get("enforcement")
    if enf:  # Phase 9: an operator checking status must see that blocking is on
        paused = "  PAUSED (ctl resume)" if enf.get("paused") else ""
        lines.append(
            f"enforcement: {d.get('blocks_active', 0)} active blocks  "
            f"blocks {enf.get('blocks', 0)}  would_block {enf.get('would_block', 0)}  "
            f"refused {enf.get('refused', 0)}  unblocks {enf.get('unblocks', 0)}  "
            f"protected {enf.get('protected', 0)}{paused}"
        )
    if d["alert_types"]:
        types = ", ".join(f"{k} {v}" for k, v in d["alert_types"].items())
        lines.append(f"alert types: {types}")
    if d["loader_stats"]:
        stats = ", ".join(f"{k} {v}" for k, v in d["loader_stats"].items())
        age = d.get("loader_stats_age")
        when = f" ({age:.0f}s ago)" if isinstance(age, int | float) else ""
        lines.append(f"kernel counters{when}: {stats}")
    return "\n".join(lines)


def _top(rows: list[dict[str, Any]]) -> str:
    out = [f"{'source':<16} {'rep':<6} {'score':>5} {'alerts':>6}  {'identity':<10} "
           f"{'last seen':<9} types"]  # fmt: skip
    now = time.time()
    for r in rows:
        ago = max(0, int(now - r["last_seen"]))
        out.append(
            f"{r['ip']:<16} {r['reputation']:<6} {r['threat_score']:>5.1f} {r['alerts']:>6}  "
            f"{r['identity']:<10} {ago:>7}s  {','.join(r['types'])}"
        )
    return "\n".join(out)


def socket_path(config: Path) -> Path:
    """The control socket named in the config, even if the rest of it is broken.

    Only `control.socket` is needed to reach the sensor. Validating the whole
    file here (as first written) meant one bad value anywhere made every
    command fail before it was sent, including `reload`, whose job is to tell
    the operator what is wrong while the sensor keeps its old config, and
    `status`, the way to ask what the sensor is doing.
    """
    try:
        return Path(load_config(config).control.socket)
    except ConfigError as exc:
        try:
            raw = json.loads(config.read_text())
        except (OSError, ValueError):
            raw = None
        ctl = raw.get("control") if isinstance(raw, dict) else None
        sock = ctl.get("socket") if isinstance(ctl, dict) else None
        if not isinstance(sock, str) or not sock or "\0" in sock:
            sock = ControlConfig.socket
        lines = [ln.strip(" -") for ln in str(exc).splitlines() if ln.strip(" -")]
        first = lines[1] if len(lines) > 1 else lines[0]  # the first problem, not the header
        more = f" (+{len(lines) - 2} more)" if len(lines) > 2 else ""
        print(f"pwdog-ctl: warning: {config} has problems: {first}{more}; using socket {sock}",
              file=sys.stderr)  # fmt: skip
        return Path(sock)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pwdog-ctl", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--config", type=Path, default=Path("config/config.json"))
    ap.add_argument("--socket", type=Path, help="control socket (default: from the config)")
    ap.add_argument("--json", action="store_true", help="print the raw JSON reply")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ping")
    sub.add_parser("status")
    top = sub.add_parser("top")
    top.add_argument("-n", type=int, default=10)
    prof = sub.add_parser("profile")
    prof.add_argument("ip")
    sub.add_parser("reload")
    sub.add_parser("blocks")
    blk = sub.add_parser("block")
    blk.add_argument("ip")
    blk.add_argument("--ttl", type=int, help="seconds (default: escalating, from the config)")
    unb = sub.add_parser("unblock")
    unb_what = unb.add_mutually_exclusive_group(required=True)
    unb_what.add_argument("ip", nargs="?")
    unb_what.add_argument("--all", action="store_true", help="lift every block")
    sub.add_parser("resume")
    args = ap.parse_args(argv)
    if args.cmd == "unblock" and args.all:
        args.cmd = "unblock_all"

    path = args.socket if args.socket is not None else socket_path(args.config)
    payload: dict[str, Any] = {}
    if args.cmd == "top":
        payload["n"] = args.n
    elif args.cmd in ("profile", "unblock"):
        payload["ip"] = args.ip
    elif args.cmd == "block":
        payload["ip"] = args.ip
        if args.ttl is not None:
            payload["ttl"] = args.ttl
    try:
        reply = request(path, args.cmd, payload)
    except (FileNotFoundError, ConnectionRefusedError):
        print(f"pwdog-ctl: no sensor is running (nothing answers on {path})", file=sys.stderr)
        return 2
    except PermissionError:
        print(f"pwdog-ctl: not allowed to use {path}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"pwdog-ctl: {exc}", file=sys.stderr)
        return 1
    if args.json or not reply.get("ok"):
        print(json.dumps(reply, indent=2))
        return 0 if reply.get("ok") else 1
    data = reply["data"]
    if args.cmd == "status":
        print(_status(data))
    elif args.cmd == "top":
        print(_top(data))
    elif args.cmd == "blocks":
        if not data:
            print("no active blocks")
        for b in data:
            kind = f"offence {b['offence']}" if b["offence"] else "manual"
            print(f"{b['ip']:<16} {b['remaining']:>6}s left of {b['ttl']}s  "
                  f"{kind}  by {b['by']}")  # fmt: skip
    elif args.cmd == "block":
        print(f"blocked {data['src']} for {data['ttl']}s (manual: not counted as an offence; "
              f"{data.get('prior_offences', 0)} prior automatic)")  # fmt: skip
    elif args.cmd == "unblock":
        print(f"unblocked {data['src']}" + ("" if data["was_blocked"] else " (was not blocked)"))
    elif args.cmd == "unblock_all":
        print(f"unblocked {len(data['unblocked'])}: {', '.join(data['unblocked']) or 'none'}")
    elif args.cmd == "reload":
        print(f"reloaded: applied {data['applied'] or 'nothing'}; "
              f"needs restart: {data['restart_needed'] or 'nothing'}")  # fmt: skip
    else:
        print(json.dumps(data, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
