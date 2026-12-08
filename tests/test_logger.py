"""Event logger: classification, files, rotation, SQLite, hash chain, retention, safety."""

import json
import os
import sqlite3
from pathlib import Path

import pytest

from pwdog.config_manager import LoggingConfig
from pwdog.logger import (
    FILES,
    EventLog,
    LogSetupError,
    classify,
    verify_chain,
)
from pwdog.logs import main as logs_main


def alert(kind: str = "syn_scan", src: str = "10.10.10.20", wall: float = 1000.0) -> dict:
    return {"event": "alert", "type": kind, "src": src, "wall": wall, "distinct_ports": 10}


def make(tmp_path: Path, **cfg) -> EventLog:
    return EventLog(LoggingConfig(dir=str(tmp_path / "logs"), **cfg))


@pytest.mark.parametrize(
    "record,expected",
    [
        (alert("syn_scan"), ("scan", "medium", "syn_scan")),
        (alert("fragment_overlap"), ("scan", "high", "fragment_overlap")),
        (alert("dns_any_query"), ("scan", "low", "dns_any_query")),
        (alert("something_new"), ("scan", "medium", "something_new")),
        ({"event": "packet"}, ("network", "info", "packet")),
        ({"event": "verified"}, ("network", "info", "verified")),
        ({"event": "loader_expired"}, ("block", "info", "loader_expired")),
        ({"event": "started"}, ("tool", "info", "started")),
        ({}, ("tool", "info", "unknown")),
    ],
)
def test_classify(record: dict, expected: tuple) -> None:
    assert classify(record) == expected


def test_records_go_to_their_file_and_database(tmp_path: Path) -> None:
    with make(tmp_path) as log:
        log.write({"event": "started", "iface": "ens160"})
        log.write(alert())
        log.write({"event": "packet", "src": "10.10.10.20"})  # raw: skipped by default
    d = tmp_path / "logs"
    scans = [json.loads(x) for x in (d / FILES["scan"]).read_text().splitlines()]
    assert len(scans) == 1 and scans[0]["severity"] == "medium" and len(scans[0]["hash"]) == 64
    assert len((d / FILES["tool"]).read_text().splitlines()) == 1
    assert (d / FILES["network"]).read_text() == ""
    db = sqlite3.connect(d / "logs.db")
    assert [r[0] for r in db.execute("SELECT type FROM events ORDER BY id")] == [
        "started", "syn_scan"]  # fmt: skip


def test_raw_events_when_enabled(tmp_path: Path) -> None:
    with make(tmp_path, raw_events=True) as log:
        log.write({"event": "packet", "src": "10.10.10.20"})
    assert (tmp_path / "logs" / FILES["network"]).read_text().count("\n") == 1


def test_permissions_are_private(tmp_path: Path) -> None:
    with make(tmp_path) as log:
        log.write(alert())
    d = tmp_path / "logs"
    assert os.stat(d).st_mode & 0o777 == 0o750
    for p in [d / "logs.db", *(d / f for f in FILES.values())]:
        assert os.stat(p).st_mode & 0o007 == 0, p


def test_rotation_keeps_n_backups(tmp_path: Path) -> None:
    with make(tmp_path, max_bytes=64 * 1024, backups=3) as log:
        for i in range(2000):
            log.write(alert(wall=1000.0 + i))
    d = tmp_path / "logs"
    names = sorted(p.name for p in d.glob("detected_scans.log*"))
    assert names == ["detected_scans.log", "detected_scans.log.1", "detected_scans.log.2",
                     "detected_scans.log.3"]
    assert all(p.stat().st_size <= 64 * 1024 for p in d.glob("detected_scans.log*"))
    # newest rotated copy holds later records than the oldest
    first = lambda p: json.loads(p.read_text().splitlines()[0])["wall"]  # noqa: E731
    assert first(d / "detected_scans.log.1") > first(d / "detected_scans.log.3")


def test_symlinked_log_file_is_refused(tmp_path: Path) -> None:
    d = tmp_path / "logs"
    d.mkdir(mode=0o750)
    target = tmp_path / "victim"
    target.write_text("")
    (d / FILES["scan"]).symlink_to(target)
    with pytest.raises(OSError):
        make(tmp_path)
    assert target.read_text() == ""


@pytest.mark.parametrize("mode", [0o777, 0o772])
def test_world_writable_dir_is_refused(tmp_path: Path, mode: int) -> None:
    d = tmp_path / "logs"
    d.mkdir()
    d.chmod(mode)
    with pytest.raises(LogSetupError, match="world-writable"):
        make(tmp_path)


def test_symlinked_dir_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o750)
    (tmp_path / "logs").symlink_to(real)
    with pytest.raises(LogSetupError, match="not a real directory"):
        make(tmp_path)


def test_chain_verifies_and_detects_edits_and_deletes(tmp_path: Path) -> None:
    with make(tmp_path) as log:
        for i in range(10):
            log.write(alert(wall=1000.0 + i))
    path = tmp_path / "logs" / "logs.db"
    db = sqlite3.connect(path)
    assert verify_chain(db) == (True, 10, "10 rows, chain intact")
    db.execute("UPDATE events SET record = replace(record, '10.10.10.20', '10.10.10.99') "
               "WHERE id = 4")
    ok, n, msg = verify_chain(db)
    assert not ok and n == 3 and "edited" in msg
    db.rollback()
    db.execute("DELETE FROM events WHERE id = 6")
    ok, n, msg = verify_chain(db)
    assert not ok and n == 5 and "removed" in msg


def test_chain_continues_across_restarts(tmp_path: Path) -> None:
    with make(tmp_path) as log:
        log.write(alert(wall=1.0))
    with make(tmp_path) as log:
        log.write(alert(wall=2.0))
    assert verify_chain(sqlite3.connect(tmp_path / "logs" / "logs.db"))[0]


def test_prune_keeps_chain_verifiable(tmp_path: Path) -> None:
    day = 86400.0
    with make(tmp_path, retention_days=30) as log:
        for i in range(10):
            log.write(alert(wall=i * 10 * day))  # day 0, 10, ..., 90
        log.prune(now=95 * day)  # keep walls >= day 65
        assert log.counters.pruned_rows == 7
        log.write(alert(wall=96 * day))
    db = sqlite3.connect(tmp_path / "logs" / "logs.db")
    assert verify_chain(db) == (True, 4, "4 rows, chain intact")
    db.execute("DELETE FROM events WHERE id = (SELECT MIN(id) FROM events)")
    assert not verify_chain(db)[0]  # deleting past the anchor is still caught


def test_prune_removes_old_rotated_files(tmp_path: Path) -> None:
    with make(tmp_path, max_bytes=64 * 1024, backups=2) as log:
        for i in range(1000):
            log.write(alert(wall=float(i)))
        old = tmp_path / "logs" / "detected_scans.log.2"
        os.utime(old, (0, 0))
        log.prune(now=31 * 86400.0)
    assert not old.exists() and (tmp_path / "logs" / "detected_scans.log").exists()


def test_write_errors_do_not_raise(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = make(tmp_path)
    log.db.close()  # simulate the database becoming unusable
    log.write(alert())
    log.write(alert())
    assert log.counters.errors == 2
    assert capsys.readouterr().err.count("log write failed") == 1  # warned once


def test_logs_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import time

    now = time.time()
    with make(tmp_path) as log:
        log.write(alert("syn_scan", wall=now))
        log.write(alert("dns_zone_transfer", src="10.10.10.30", wall=now))
        log.write(alert("syn_scan", wall=now - 7200))
    d = ["--dir", str(tmp_path / "logs")]
    assert logs_main([*d, "query", "--type", "syn_scan", "--since", "1h"]) == 0
    out = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert len(out) == 1 and out[0]["type"] == "syn_scan"
    assert logs_main([*d, "query", "--severity", "high"]) == 0
    assert json.loads(capsys.readouterr().out)["src"] == "10.10.10.30"
    assert logs_main([*d, "tail", "-n", "2"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2
    assert logs_main([*d, "stats"]) == 0
    assert "dns_zone_transfer" in capsys.readouterr().out
    assert logs_main([*d, "verify"]) == 0
    assert capsys.readouterr().out.startswith("OK: 3 rows")
    con = sqlite3.connect(tmp_path / "logs" / "logs.db")
    con.execute("DELETE FROM events WHERE id=2")
    con.commit()
    assert logs_main([*d, "verify"]) == 1


def test_query_filters_are_not_sql(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with make(tmp_path) as log:
        log.write(alert())
    assert logs_main(["--dir", str(tmp_path / "logs"), "query", "--type",
                      "x' OR '1'='1"]) == 0
    assert capsys.readouterr().out == ""


def test_cli_cannot_write(tmp_path: Path) -> None:
    with make(tmp_path) as log:
        log.write(alert())
    from pwdog.logs import open_ro

    db = open_ro(tmp_path / "logs")
    with pytest.raises(sqlite3.OperationalError):
        db.execute("DELETE FROM events")
