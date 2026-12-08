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
