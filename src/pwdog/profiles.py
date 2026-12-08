"""`python -m pwdog.profiles`: read the attacker profiles the sensor keeps (read-only).

    python -m pwdog.profiles list [--min-score 30]    one line per source, worst first
    python -m pwdog.profiles show 10.10.10.20         one profile in full (JSON)

Scores are shown as they are NOW, decayed since each source's last alert, so
an address that stopped scanning fades without the sensor having to run.
The store is opened read-only with O_NOFOLLOW; this tool never writes it.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path
from typing import Any

from pwdog.profiler import STORE_NAME, profile_from_dict, read_store


def load(directory: Path) -> tuple[list[dict[str, Any]], float]:
    path = directory / STORE_NAME
    try:
        doc = read_store(path)
    except FileNotFoundError:
        raise SystemExit(f"no profile store at {path} (no alerts yet?)") from None
    except (OSError, ValueError) as exc:
        raise SystemExit(f"can't read {path}: {exc}") from None
    half_life = float(doc.get("half_life_hours", 24)) * 3600.0
    levels = doc.get("levels", {})
    medium, high = float(levels.get("medium", 30)), float(levels.get("high", 70))
    now = time.time()
    out = []
    for obj in doc.get("profiles", []):
        try:
            prof = profile_from_dict(obj, 1000)
        except ValueError:
            continue
        row = prof.as_dict(now, half_life)
        score = row["threat_score"]
        # The level as of now: the stored one is from the last alert or decay check.
        row["reputation"] = "high" if score >= high else "medium" if score >= medium else "low"
        out.append(row)
    out.sort(key=lambda p: p["threat_score"], reverse=True)
    return out, now


def _ago(seconds: float) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{int(seconds // size)}{unit} ago"
    return f"{int(seconds)}s ago"


def _where(geo: dict[str, Any]) -> str:
    if geo.get("scope") != "global":
        return str(geo.get("scope", "?"))
    if not geo.get("found"):
        return "unknown"
    parts = [geo.get("city"), geo.get("country")]
    place = ", ".join(str(p) for p in parts if p)
    org = f" AS{geo['asn']} {geo.get('org') or ''}".rstrip() if geo.get("asn") else ""
    return (place + org).strip() or "unknown"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pwdog.profiles", description=__doc__.split("\n")[0])
    ap.add_argument("--dir", type=Path, default=Path("logs"), help="log directory (default logs)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list", help="every profile, highest threat score first")
    ls.add_argument("--min-score", type=float, default=0.0)
    show = sub.add_parser("show", help="one profile as JSON")
    show.add_argument("ip")
    args = ap.parse_args(argv)

    profiles, now = load(args.dir)
    if args.cmd == "show":
        try:
            ip = str(ipaddress.ip_address(args.ip))
        except ValueError:
            ap.error(f"not an IP address: {args.ip!r}")
        for prof in profiles:
            if prof["ip"] == ip:
                print(json.dumps(prof, indent=2))
                return 0
        print(f"no profile for {ip}", file=sys.stderr)
        return 1

    rows = [p for p in profiles if p["threat_score"] >= args.min_score]
    print(f"{'source':<16} {'rep':<6} {'score':>5} {'alerts':>6}  {'identity':<10} "
          f"{'last seen':<10} {'os':<20} {'where':<24} types")  # fmt: skip
    for p in rows:
        hint = p["os_hint"]
        os_guess = hint["os_guess"] if hint else "-"
        types = ",".join(sorted(p["scan_counts"]))
        print(
            f"{p['ip']:<16} {p['reputation']:<6} {p['threat_score']:>5.1f} {p['alerts']:>6}  "
            f"{p['identity']:<10} {_ago(now - p['last_seen']):<10} {os_guess[:20]:<20} "
            f"{_where(p['geo'])[:24]:<24} {types}"
        )
    print(f"{len(rows)} profile(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
