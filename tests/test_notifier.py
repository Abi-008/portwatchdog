"""Desktop notifier: text safety, storm control, database follower, notify-send argv (Phase 7)."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from pwdog import notifier
from pwdog.config_manager import LoggingConfig, NotifierConfig
from pwdog.logger import EventLog
from pwdog.notifier import Desktop, Policy, Popup, Reader, describe_alert, type_name

SRC = "10.10.10.20"


def alert(kind: str = "syn_scan", src: str = SRC, severity: str = "medium", **kw) -> dict:
    return {"event": "alert", "type": kind, "src": src, "severity": severity,
            "distinct_ports": 10, "sample_ports": [21, 22, 80, 443, 3306, 8080],
            "threat_score": 30.0, "identity": "unverified"} | kw  # fmt: skip


def rep(to: str = "high", src: str = SRC) -> dict:
    return {"event": "reputation", "src": src, "from": "medium", "to": to,
            "threat_score": 90.0, "identity": "verified", "severity": to}  # fmt: skip


# ---------------------------------------------------------------- text


def test_alert_popup_text_uses_only_validated_fields() -> None:
    p = describe_alert(alert())
    assert p is not None
    assert p.summary == "SYN scan from 10.10.10.20"
    assert p.body == (
        "10 ports (21, 22, 80, 443, 3306, …) · medium severity · address unverified · "
        "threat score 30"
    )
    assert p.urgency == "normal" and not p.sound
    high = describe_alert(alert("http_recon_path", severity="high"))
    assert high is not None and high.urgency == "critical" and high.sound


def test_attacker_text_never_reaches_the_popup() -> None:
    evil = alert(
        "http_recon_path",
        reason='<a href="https://evil.example">click</a>',
        samples=["/<b>admin</b>"],
        type_extra="x",
    )
    p = describe_alert(evil)
    assert p is not None
    assert "evil" not in p.summary + p.body and "admin" not in p.summary + p.body
    # A forged source or type can't inject markup either.
    assert describe_alert(alert(src="<b>1.2.3.4</b>")) is None
    weird = describe_alert(alert(kind='<i>x</i>"&'))
    assert weird is not None and "<" not in weird.summary and '"' not in weird.summary
    assert type_name("<script>") == "script"
    assert notifier.safe("a<b>&") == "a&lt;b&gt;&amp;"


# ---------------------------------------------------------------- policy


def test_one_popup_per_source_then_a_summary() -> None:
    pol = Policy(NotifierConfig(source_cooldown=60, max_per_minute=100))
    first = pol.feed("scan", alert("syn_scan"), 0.0)
    assert len(first) == 1
    for i, kind in enumerate(["fin_scan", "null_scan", "fin_scan"]):
        assert pol.feed("scan", alert(kind), 1.0 + i) == []
    assert pol.tick(30.0) == []  # cooldown not over yet
    (summary,) = pol.tick(60.0)
    assert summary.summary == "10.10.10.20: still scanning"
    assert summary.body == "3 more alerts: FIN scan, NULL scan"
    assert pol.tick(200.0) == []  # nothing new held back
    # Another source is not held back by the first one's cooldown.
    assert len(pol.feed("scan", alert(src="10.10.10.30"), 2.0)) == 1


def test_new_high_severity_type_breaks_through_the_cooldown() -> None:
    pol = Policy(NotifierConfig(source_cooldown=60, max_per_minute=100))
    assert len(pol.feed("scan", alert("syn_scan"), 0.0)) == 1
    (spoof,) = pol.feed("scan", alert("http_spoof_header", severity="high"), 5.0)
    assert spoof.urgency == "critical" and spoof.summary.startswith("Spoofed client-IP")
    # The same high type again is held back like any repeat...
    assert pol.feed("scan", alert("http_spoof_header", severity="high"), 10.0) == []
    # ...and the summary carrying it is urgent.
    (summary,) = pol.tick(70.0)
    assert summary.urgency == "critical" and "Spoofed client-IP header" in summary.body
    assert pol.feed("scan", alert("fin_scan"), 71.0) == []  # medium repeats still wait
    (calm,) = pol.tick(140.0)
    assert calm.urgency == "normal"


def test_below_min_severity_and_non_scan_rows_are_ignored() -> None:
    pol = Policy(NotifierConfig(min_severity="high"))
    assert pol.feed("scan", alert(severity="medium"), 0.0) == []
    assert pol.feed("tool", {"event": "started"}, 0.0) == []
    assert pol.feed("network", alert(severity="high"), 0.0) == []
    assert len(pol.feed("scan", alert(severity="high"), 0.0)) == 1


def test_reputation_rise_shows_and_high_bypasses_every_limit() -> None:
    pol = Policy(NotifierConfig(max_per_minute=1, source_cooldown=60))
    assert len(pol.feed("scan", alert(), 0.0)) == 1  # uses the whole minute's budget
    medium = pol.feed("scan", rep("medium"), 1.0)
    assert medium == []  # rate-capped
    (high,) = pol.feed("scan", rep("high"), 2.0)
    assert high.summary == "10.10.10.20 is now high risk" and high.urgency == "critical"
    assert high.body == "threat score 90 · address verified"
    assert pol.feed("scan", rep("low"), 3.0) == []  # decays aren't news


def test_alert_storm_is_capped_and_counted() -> None:
    pol = Policy(NotifierConfig(max_per_minute=6, source_cooldown=60))
    shown = []
    for i in range(50):  # 50 different (spoofed) sources in one second
        shown += pol.feed("scan", alert(src=f"198.51.100.{i}"), 0.5)
    assert len(shown) == 6
    (storm,) = pol.tick(1.0)
    assert storm.summary == "PortWatchdog: alert storm"
    assert storm.body.startswith("44 alerts not shown")
    assert pol.tick(2.0) == []  # one storm notice per minute at most


def test_source_state_is_bounded() -> None:
    pol = Policy(NotifierConfig(max_per_minute=120))
    for i in range(notifier.MAX_SOURCES + 50):
        pol.feed("scan", alert(src=f"10.{i // 250}.{i % 250}.1"), float(i))
    assert len(pol.sources) == notifier.MAX_SOURCES


# ---------------------------------------------------------------- reader


def test_reader_follows_new_rows_only(tmp_path: Path) -> None:
    log = EventLog(LoggingConfig(dir=str(tmp_path)))
    log.write(alert("syn_scan") | {"wall": 1.0})  # before the notifier started
    log.flush()
    reader = Reader(tmp_path)
    assert reader.poll() == []  # history isn't replayed
    log.write(alert("http_recon_path") | {"wall": 2.0})
    log.write({"event": "started"})
    log.flush()
    rows = reader.poll()
    assert [(c, r.get("type"), r["severity"]) for c, r in rows] == [
        ("scan", "http_recon_path", "high"),
        ("tool", None, "info"),
    ]
    assert reader.poll() == []
    replay = Reader(tmp_path, from_start=True).poll()
    assert len(replay) == 3
    log.close()


def test_reader_waits_for_the_database(tmp_path: Path) -> None:
    reader = Reader(tmp_path / "missing")
    assert reader.poll() == []


def test_reader_cannot_write(tmp_path: Path) -> None:
    log = EventLog(LoggingConfig(dir=str(tmp_path)))
    log.flush()
    reader = Reader(tmp_path)
    reader.poll()
    assert reader.db is not None
    with pytest.raises(Exception, match="readonly"):
        reader.db.execute("DELETE FROM events")
    log.close()


# ---------------------------------------------------------------- desktop


@pytest.fixture
def fake_desktop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A notify-send and paplay on PATH that record their argv."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls.jsonl"
    for name in ("notify-send", "paplay"):
        script = bindir / name
        script.write_text(
            "#!/usr/bin/env python3\nimport json, sys\n"
            f"open({str(calls)!r}, 'a').write(json.dumps(sys.argv) + '\\n')\n"
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    return calls


def _calls(path: Path) -> list[list[str]]:
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_desktop_calls_notify_send_with_safe_argv(fake_desktop: Path, tmp_path: Path) -> None:
    sound = tmp_path / "beep.oga"
    sound.write_bytes(b"x")
    d = Desktop(NotifierConfig(sound_file=str(sound)), log=lambda m: None)
    assert not d.console
    d.show(Popup("--help", "-x body", "critical", sound=True))
    for p in d._players:
        p.wait(5)
    calls = _calls(fake_desktop)
    notify = next(c for c in calls if c[0].endswith("notify-send"))
    assert notify[1:] == [
        "--app-name=PortWatchdog", "--urgency=critical", "--icon=security-high",
        "--expire-time=10000", "--", "--help", "-x body",
    ]  # fmt: skip
    assert any(c[0].endswith("paplay") and c[1] == str(sound) for c in calls)


def test_pipewire_desktop_without_paplay_uses_pw_play(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lab, Phase 7: Ubuntu 24.04 has pw-play but no paplay; sound must still work."""
    bindir = tmp_path / "only"
    bindir.mkdir()
    calls = tmp_path / "calls.jsonl"
    for name in ("notify-send", "pw-play"):
        script = bindir / name
        script.write_text(
            f"#!{sys.executable}\nimport json, sys\n"
            f"open({str(calls)!r}, 'a').write(json.dumps(sys.argv) + '\\n')\n"
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", str(bindir))  # nothing else: no system paplay can win
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    sound = tmp_path / "beep.oga"
    sound.write_bytes(b"x")
    d = Desktop(NotifierConfig(sound_file=str(sound)), log=lambda m: None)
    assert d.player is not None and d.player.endswith("pw-play")
    d.show(Popup("Port scan", "body", "critical", sound=True))
    for p in d._players:
        p.wait(5)
    assert any(c[0].endswith("pw-play") and c[1] == str(sound) for c in _calls(calls))


def test_no_session_bus_falls_back_to_stdout(
    fake_desktop: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/nonexistent")
    messages: list[str] = []
    d = Desktop(NotifierConfig(), log=messages.append)
    assert d.console and "no desktop session bus" in messages[0]
    d.show(Popup("SYN scan from 10.10.10.20", "body", "normal"))
    assert json.loads(capsys.readouterr().out)["notify"] == "SYN scan from 10.10.10.20"
    assert _calls(fake_desktop) == []


def test_failing_notify_send_is_reported_once(tmp_path: Path, monkeypatch) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    bad = bindir / "notify-send"
    bad.write_text("#!/bin/sh\necho 'no server' >&2\nexit 1\n")
    bad.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/x")
    messages: list[str] = []
    d = Desktop(NotifierConfig(sound=False), log=messages.append)
    d.show(Popup("a", "b", "normal"))
    d.show(Popup("a", "b", "normal"))
    assert d.failures == 2 and len(messages) == 1 and "no server" in messages[0]


def test_run_once_end_to_end(fake_desktop: Path, tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    log = EventLog(LoggingConfig(dir=str(logs)))
    log.write(alert("xmas_scan"))
    log.write(alert("fin_scan"))  # same source, inside the cooldown
    log.write(rep("medium") | {"severity": "medium"})
    log.flush()
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "interface": "eth0",
                               "logging": {"dir": str(logs)},
                               "notifier": {"sound": False}}))  # fmt: skip
    cfg.chmod(0o644)
    assert notifier.run(cfg, from_start=True, once=True) == 0
    summaries = [c[-2] for c in _calls(fake_desktop)]
    assert summaries == ["Xmas scan from 10.10.10.20", "10.10.10.20 is now medium risk"]
    log.close()


def test_block_decisions_pop_up_and_bypass_the_rate_cap() -> None:
    pol = Policy(NotifierConfig(max_per_minute=1))
    assert len(pol.feed("scan", alert(), 0.0)) == 1  # budget used
    block = {"event": "block", "src": SRC, "ttl": 600, "by": "auto", "threat_score": 90.0}
    (p,) = pol.feed("block", block, 1.0)
    assert p.summary == "Blocked 10.10.10.20 for 10 min" and p.urgency == "critical" and p.sound
    assert "undo: pwdog.ctl unblock" in p.body
    would = {"event": "would_block", "src": SRC, "ttl": 3600, "by": "auto"}
    assert pol.feed("block", would, 2.0) == []  # rate-capped like any normal pop-up
    pol2 = Policy(NotifierConfig())
    (w,) = pol2.feed("block", would, 0.0)
    assert w.summary == "Would block 10.10.10.20 (1 h)" and w.urgency == "normal"
    for quiet in ({"event": "unblock", "src": SRC}, {"event": "loader_expired", "addr": SRC},
                  {"event": "block", "src": "<b>x</b>", "ttl": 5}):  # fmt: skip
        assert pol2.feed("block", quiet, 3.0) == []
