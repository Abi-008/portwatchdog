"""The harness scorer lines up sensor alerts with scenario time windows."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "harness", Path(__file__).resolve().parents[1] / "scripts" / "harness.py"
)
harness = importlib.util.module_from_spec(SPEC)
sys.modules["harness"] = harness  # dataclasses look the module up by name
SPEC.loader.exec_module(harness)


def write(tmp_path: Path, scenarios: list[dict], alerts: list[dict]) -> tuple[Path, Path]:
    m = tmp_path / "run.json"
    m.write_text(json.dumps({"target": "10.10.10.10", "scenarios": scenarios}))
    log = tmp_path / "sensor.jsonl"
    log.write_text("\n".join(json.dumps(a) for a in alerts) + "\nnot json\n")
    return m, log


def test_all_expected_alerts_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m, log = write(
        tmp_path,
        [{"name": "syn", "expect": ["syn_scan"], "start": 100, "end": 110},
         {"name": "benign", "expect": [], "start": 120, "end": 130}],
        [{"event": "alert", "type": "syn_scan", "wall": 101.5},
         {"event": "packet", "wall": 125}],
    )
    assert harness.score(m, log) == 0
    assert "2/2 scenarios passed" in capsys.readouterr().out


def test_alert_during_benign_fails(tmp_path: Path) -> None:
    m, log = write(tmp_path, [{"name": "benign", "expect": [], "start": 100, "end": 110}],
                   [{"event": "alert", "type": "syn_scan", "wall": 105}])
    assert harness.score(m, log) == 1


def test_missing_alert_fails(tmp_path: Path) -> None:
    m, log = write(tmp_path, [{"name": "fin", "expect": ["fin_scan"], "start": 100, "end": 110}],
                   [{"event": "alert", "type": "fin_scan", "wall": 200}])
    assert harness.score(m, log) == 1


def test_run_refuses_targets_outside_the_lab(tmp_path: Path) -> None:
    assert harness.run("8.8.8.8", tmp_path / "x.json") == 2


# ---------------------------------------------------------------- Phase 11


def sc(name: str, expect: list[str], srcs: list[str], start: float, end: float,
       **kw: object) -> dict:  # fmt: skip
    return {"name": name, "suite": "matrix", "expect": expect, "srcs": srcs,
            "start": start, "end": end} | kw  # fmt: skip


def alert(kind: str, src: str, wall: float) -> dict:
    return {"event": "alert", "type": kind, "src": src, "wall": wall}


def test_cells_only_count_alerts_from_their_own_sources(tmp_path: Path) -> None:
    """Parallel cells overlap in time; each is judged on its own address."""
    m, log = write(tmp_path,
                   [sc("syn_T1", ["slow_scan"], ["10.10.10.100"], 100, 300),
                    sc("fin_T1", ["slow_scan"], ["10.10.10.101"], 100, 300)],
                   [alert("slow_scan", "10.10.10.100", 250)])  # fmt: skip
    assert harness.score(m, log) == 1  # fin_T1 raised nothing


def test_decoy_scenario_needs_every_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    srcs = ["10.10.10.100", "10.10.10.101", "10.10.10.102"]
    m, log = write(tmp_path, [sc("decoys", ["syn_scan"], srcs, 100, 110)],
                   [alert("syn_scan", s, 105) for s in srcs[:2]])  # fmt: skip
    assert harness.score(m, log) == 1
    m, log = write(tmp_path, [sc("decoys", ["syn_scan"], srcs, 100, 110)],
                   [alert("syn_scan", s, 105) for s in srcs])  # fmt: skip
    assert harness.score(m, log) == 0
    assert "first alert" in capsys.readouterr().out


def test_info_rows_are_recorded_not_scored(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, log = write(tmp_path, [sc("udp", [], ["10.10.10.100"], 100, 110, info=True)],
                   [alert("syn_scan", "10.10.10.100", 105)])  # fmt: skip
    assert harness.score(m, log) == 0
    out = capsys.readouterr().out
    assert "| INFO |" in out and "0/0 scenarios passed (1 INFO not scored)" in out


def test_stray_alerts_from_unknown_sources_fail_the_run(tmp_path: Path) -> None:
    m, log = write(tmp_path, [sc("syn_T3", ["syn_scan"], ["10.10.10.100"], 100, 110)],
                   [alert("syn_scan", "10.10.10.100", 101),
                    alert("ack_scan", "93.184.216.34", 105)])  # fmt: skip
    assert harness.score(m, log) == 1


def test_local_traffic_is_judged_on_any_unused_source(tmp_path: Path) -> None:
    m, log = write(tmp_path, [sc("local_web", [], ["*"], 100, 130, suite="benign")],
                   [alert("ack_scan", "151.101.1.1", 120)])  # fmt: skip
    assert harness.score(m, log) == 1
    m, log = write(tmp_path, [sc("local_web", [], ["*"], 100, 130, suite="benign")], [])
    assert harness.score(m, log) == 0


def test_spoof_pool_must_stay_in_the_lab() -> None:
    net = harness.ipaddress.ip_network("10.10.10.0/24")
    assert harness.parse_pool("10.10.10.100-10.10.10.102", net) == [
        "10.10.10.100", "10.10.10.101", "10.10.10.102"]  # fmt: skip
    with pytest.raises(ValueError):
        harness.parse_pool("10.10.10.250-10.10.11.5", net)
    assert harness.run("10.10.10.10", Path("/nonexistent/x.json"), only={"syn_T3"},
                       pool="8.8.8.0-8.8.8.9") == 2  # fmt: skip


def test_matrix_covers_every_type_and_timing() -> None:
    names = {s.name for s in harness.SCENARIOS if s.suite == "matrix"}
    assert len(names) == 30
    for kind in ("syn", "fin", "null", "xmas", "ack", "maimon"):
        for timing in ("T1", "T2", "T3", "T4", "T5"):
            assert f"{kind}_{timing}" in names
    spoofed = [s for s in harness.SCENARIOS if s.spoof]
    assert all("{src}" in s.argv for s in spoofed)  # every spoofed command uses its source


def test_udp_suite_and_builtins() -> None:
    """ADR-0024: the UDP gap rows are scored now, and every built-in exists."""
    udp = {s.name: s for s in harness.SCENARIOS if s.suite == "udp"}
    for t in ("T1", "T2", "T3", "T4", "T5"):
        assert f"udp_{t}" in udp
    assert udp["udp_T1"].expect == ("udp_slow_scan",)
    assert udp["udp_under"].expect == () and not udp["udp_under"].info
    by_name = {s.name: s for s in harness.SCENARIOS}
    assert by_name["udp"].expect == ("udp_scan",) and not by_name["udp"].info
    assert by_name["hp_udp"].expect == ("udp_scan",) and not by_name["hp_udp"].info
    for s in harness.SCENARIOS:
        if not s.argv:
            assert s.name in harness.BUILTIN


def test_local_udp_peer_must_be_in_the_lab(tmp_path: Path) -> None:
    assert harness.local(tmp_path / "l.json", udp_peer="8.8.8.8") == 2
