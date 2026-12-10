#!/usr/bin/env python3
"""Make the service's /etc/portwatchdog/config.json from the repo's config (Phase 10).

    python3 scripts/service_config.py config/config.json --admin-uid 1000 > out.json
    python3 scripts/service_config.py config/config.json --interface eth0 \
        --clear-allowlist --allow 192.168.1.1/32 > out.json     (scripts/install.sh)

Keeps every detection setting you tuned in the lab and changes only what
the service must have somewhere else:

    logging.dir              /var/log/pwdog            (systemd LogsDirectory)
    control.socket           /run/pwdog/pwdog.sock     (systemd RuntimeDirectory)
    profiler.geoip_*_db      /usr/local/share/pwdog/geoip/...  (root-owned, read-only)
    control.admin_uids       + the installing user, so `pwdog block` works for them

The result is validated with the sensor's own config loader before it is
printed, so `make install-service` never installs a config the service
would refuse.

A fresh install on someone else's machine (scripts/install.sh) also sets
the things that are specific to the lab VM in config/config.json:

    interface                --interface (install.sh detects the default-route card)
    allowlist                --clear-allowlist drops the lab's 10.10.10.1, then
                             --allow adds this machine's gateway and DNS servers
    mode                     --mode (alert_only unless asked otherwise)
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from pwdog.config_manager import ConfigError, load_config

LOG_DIR = "/var/log/pwdog"
SOCKET = "/run/pwdog/pwdog.sock"
GEOIP_DIR = "/usr/local/share/pwdog/geoip"


def service_config(
    raw: dict,
    admin_uids: list[int],
    *,
    interface: str | None = None,
    clear_allowlist: bool = False,
    allow: list[str] | None = None,
    mode: str | None = None,
) -> dict:
    out = json.loads(json.dumps(raw))  # deep copy
    if interface is not None:
        out["interface"] = interface
    if mode is not None:
        out["mode"] = mode
    if clear_allowlist or allow:
        current = [] if clear_allowlist else list(out.get("allowlist", []))
        # Order kept, duplicates dropped, so the file reads the way it was asked for.
        out["allowlist"] = list(dict.fromkeys(current + list(allow or [])))
    out.setdefault("logging", {})["dir"] = LOG_DIR
    control = out.setdefault("control", {})
    control["socket"] = SOCKET
    control["admin_uids"] = sorted(set(control.get("admin_uids", [])) | set(admin_uids))
    prof = out.setdefault("profiler", {})
    for key in ("geoip_city_db", "geoip_asn_db"):
        if prof.get(key):
            prof[key] = f"{GEOIP_DIR}/{Path(prof[key]).name}"
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("source", type=Path)
    ap.add_argument("--admin-uid", type=int, action="append", default=[])
    ap.add_argument("--interface", help="the card to watch (replaces the lab's ens160)")
    ap.add_argument("--clear-allowlist", action="store_true",
                    help="start from an empty allowlist (drops the lab's entries)")
    ap.add_argument("--allow", action="append", default=[], metavar="CIDR",
                    help="add an address or network to the allowlist (repeatable)")
    ap.add_argument("--mode", choices=["alert_only", "enforce"])
    args = ap.parse_args(argv)
    for uid in args.admin_uid:
        if uid <= 0:
            ap.error(f"--admin-uid must be a normal user's uid, got {uid}")
    out = service_config(
        json.loads(args.source.read_text()),
        args.admin_uid,
        interface=args.interface,
        clear_allowlist=args.clear_allowlist,
        allow=args.allow,
        mode=args.mode,
    )
    text = json.dumps(out, indent=2) + "\n"
    with tempfile.NamedTemporaryFile("w", suffix=".json") as tmp:
        tmp.write(text)
        tmp.flush()
        try:
            load_config(tmp.name)
        except ConfigError as exc:
            print(f"service_config: the result would be rejected:\n{exc}", file=sys.stderr)
            return 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
