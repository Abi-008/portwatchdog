"""Smoke test: the package installs and reports the same version as pyproject.toml."""

import tomllib
from pathlib import Path

import pwdog


def test_version_matches_pyproject() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    declared = tomllib.loads(pyproject.read_text())["project"]["version"]
    assert pwdog.__version__ == declared
