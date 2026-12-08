"""`python -m pwdog.logs`: read the sensor's log database (read-only).

    python -m pwdog.logs tail [-n 20]                 newest events
    python -m pwdog.logs query --type syn_scan --src 10.10.10.20 --since 1h --severity high
    python -m pwdog.logs stats [--since 24h]          counts by type and severity
    python -m pwdog.logs verify                       recompute the hash chain

The database is opened read-only (SQLite URI mode=ro), so this tool can't
change what it reports on. Filters go into parameterised SQL, never into the
SQL text.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

from pwdog.logger import DB_NAME, verify_chain

SINCE = re.compile(r"(\d+)([smhd])")
UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_since(text: str) -> float:
    """'90s', '15m', '2h', '7d' -> seconds."""
    m = SINCE.fullmatch(text)
    if not m:
        raise argparse.ArgumentTypeError(f"expected a duration like 15m, 2h or 7d, got {text!r}")
    return int(m.group(1)) * UNIT[m.group(2)]


def open_ro(directory: Path) -> sqlite3.Connection:
    path = (directory / DB_NAME).resolve()
    if not path.is_file():
        raise SystemExit(f"no log database at {path}")
    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)


def query(db: sqlite3.Connection, args: argparse.Namespace) -> list[dict[str, object]]:
    where, params = [], []
    if getattr(args, "type", None):
        where.append("type = ?")
        params.append(args.type)
    if getattr(args, "src", None):
        where.append("src = ?")
        params.append(args.src)
    if getattr(args, "severity", None):
        where.append("severity = ?")
        params.append(args.severity)
    if getattr(args, "since", None):
        where.append("wall >= ?")
        params.append(time.time() - args.since)
    sql = "SELECT record FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(args.limit)
    rows = [json.loads(r[0]) for r in db.execute(sql, params)]
    return rows[::-1]  # oldest first, like a log


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pwdog-logs", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--dir", type=Path, default=Path("logs"), help="log directory")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tail", help="newest events")
    t.add_argument("-n", "--limit", type=int, default=20)
    q = sub.add_parser("query", help="filter events")
    q.add_argument("--type")
    q.add_argument("--src")
    q.add_argument("--severity", choices=("high", "medium", "low", "info"))
    q.add_argument("--since", type=parse_since)
    q.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("stats", help="counts by type and severity")
    s.add_argument("--since", type=parse_since)
    sub.add_parser("verify", help="check the hash chain")
    args = ap.parse_args(argv)

    with open_ro(args.dir) as db:
        if args.cmd in ("tail", "query"):
            for rec in query(db, args):
                print(json.dumps(rec, separators=(",", ":")))
            return 0
        if args.cmd == "stats":
            since = time.time() - args.since if args.since else 0.0
            rows = db.execute(
                "SELECT severity, type, COUNT(*), COUNT(DISTINCT src) FROM events"
                " WHERE wall >= ? GROUP BY severity, type ORDER BY severity, COUNT(*) DESC",
                (since,),
            ).fetchall()
            print(f"{'severity':8} {'type':22} {'events':>7} {'sources':>7}")
            for sev, kind, n, srcs in rows:
                print(f"{sev:8} {kind:22} {n:7} {srcs:7}")
            return 0
        ok, _, msg = verify_chain(db)
        print(("OK: " if ok else "TAMPERED: ") + msg)
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
