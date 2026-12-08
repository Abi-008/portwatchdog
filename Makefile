# PortWatchdog v2 developer commands. Run `make help` for the list.
#
# Every target that needs Python calls the project's own virtual environment
# (.venv) directly, so you don't have to remember to activate it first.

PY      ?= python3
VENV    := .venv
VPY     := $(VENV)/bin/python
IFACE   ?=

.DEFAULT_GOAL := help
.PHONY: help venv install test lint verify env-report clean

help:  ## List the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-11s %s\n", $$1, $$2}'

$(VPY):
	$(PY) -m venv $(VENV)
	$(VPY) -m pip install --upgrade pip

venv: $(VPY)  ## Create .venv (once per machine)

install: $(VPY)  ## Install pwdog in editable mode with the test tools
	$(VPY) -m pip install -e ".[dev]"

test:  ## Run the test suite (run make install once first)
	$(VPY) -m pytest

lint:  ## Static checks: ruff, plus shellcheck if installed
	$(VPY) -m ruff check src tests
	@if command -v shellcheck >/dev/null; then shellcheck scripts/*.sh; else echo "shellcheck not installed, skipped"; fi

verify:  ## Check kernel, BTF, NIC driver and BPF toolchain (IFACE=<card> optional)
	@scripts/verify_env.sh $(IFACE)

env-report:  ## Save the verify output to notes/env-report.txt (commit it)
	@{ echo "# $$(hostname) $$(date -Iseconds)"; scripts/verify_env.sh $(IFACE); } | tee notes/env-report.txt
	@echo "saved notes/env-report.txt"

clean:  ## Remove build and test leftovers (keeps .venv)
	rm -r -f build dist src/pwdog.egg-info .pytest_cache .ruff_cache
	find src tests -name __pycache__ -type d -prune -exec rm -r -f {} +
