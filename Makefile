# PortWatchdog v2 developer commands. Run `make help` for the list.
#
# Every target that needs Python calls the project's own virtual environment
# (.venv) directly, so you don't have to remember to activate it first.

PY      ?= python3
VENV    := .venv
VPY     := $(VENV)/bin/python
IFACE   ?=
BPFTOOL ?= bpftool
CLANG   ?= clang
BUILD   := build/bpf
LIBEXEC := /usr/local/libexec/pwdog
# Who may run the loader: the pwdog group once the service is installed
# (you are added to it), else your own group.
LOADER_GROUP = $$(getent group pwdog >/dev/null && echo pwdog || id -gn)
# The notifier follows the service's logs once the service is installed.
NOTIFY_CONFIG := $(if $(wildcard /etc/portwatchdog/config.json),/etc/portwatchdog/config.json,$(CURDIR)/config/config.json)
SERVICE_VENV  := /opt/pwdog/venv
GEOIP_SHARE   := /usr/local/share/pwdog/geoip
# Hardened userspace build: fortify, stack protector, full RELRO, PIE.
LOADER_CFLAGS := -O2 -g -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
                 -fPIE -pie -Wl,-z,relro,-z,now

.DEFAULT_GOAL := help
.PHONY: help venv install test lint verify env-report bpf install-loader run run-log score logs profiles status geoip notify install-notifier uninstall-notifier install-service uninstall-service check-sandbox score-service test-bpf clean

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
	$(VPY) -m ruff check src tests scripts
	@if command -v shellcheck >/dev/null; then shellcheck scripts/*.sh; else echo "shellcheck not installed, skipped"; fi

verify:  ## Check kernel, BTF, NIC driver and BPF toolchain (IFACE=<card> optional)
	@scripts/verify_env.sh $(IFACE)

env-report:  ## Save the verify output to notes/env-report.txt (commit it)
	@{ echo "# $$(hostname) $$(date -Iseconds)"; scripts/verify_env.sh $(IFACE); } | tee notes/env-report.txt
	@echo "saved notes/env-report.txt"

bpf: $(BUILD)/pwdog-loader  ## Build the XDP program and its loader

$(BUILD):
	mkdir -p $@

# vmlinux.h: every kernel type, generated from this kernel's BTF (CO-RE).
$(BUILD)/vmlinux.h: | $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# vmlinux.h is generated from the running kernel, not written by us: newer
# kernels' BTF dumps contain lines clang warns about (kernel 7.0: "declaration
# does not declare anything" for nested forward declarations). -isystem marks
# that directory as system headers, so its warnings are hidden, while -Werror
# still fails the build on any warning in OUR code (pwdog.bpf.c, pwdog.h).
BPF_CFLAGS := -O2 -g -Wall -Wextra -Werror -target bpf -D__TARGET_ARCH_x86

$(BUILD)/pwdog.bpf.o: bpf/pwdog.bpf.c bpf/pwdog.h $(BUILD)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -isystem $(BUILD) -Ibpf -c $< -o $@

# The skeleton embeds the BPF object in a C header with typed handles to it.
$(BUILD)/pwdog.skel.h: $(BUILD)/pwdog.bpf.o
	$(BPFTOOL) gen skeleton $< name pwdog_bpf > $@

$(BUILD)/pwdog-loader: bpf/pwdog_loader.c bpf/pwdog.h $(BUILD)/pwdog.skel.h
	$(CC) $(LOADER_CFLAGS) -I$(BUILD) -Ibpf $< -o $@ -lbpf -lelf -lz

install-loader: bpf  ## (sudo) Install the loader root-owned with exactly 3 capabilities
	sudo install -d -o root -g root -m 0755 $(LIBEXEC)
	sudo install -o root -g $(LOADER_GROUP) -m 0750 $(BUILD)/pwdog-loader $(LIBEXEC)/pwdog-loader
	sudo setcap cap_bpf,cap_net_admin,cap_perfmon=ep $(LIBEXEC)/pwdog-loader
	getcap $(LIBEXEC)/pwdog-loader

run:  ## Run the sensor (alert only) with config/config.json; Ctrl+C stops it
	$(VPY) -m pwdog.sensor --config config/config.json

run-log:  ## Run the sensor, alerts only, also saved to notes/harness/sensor.jsonl
	@mkdir -p notes/harness
	$(VPY) -m pwdog.sensor --config config/config.json --alerts-only | tee notes/harness/sensor.jsonl

profiles:  ## Attacker profiles, highest threat score first (logs/attacker_profiles.json)
	$(VPY) -m pwdog.profiles list

status:  ## Ask the running sensor what it is doing (control socket); also: pwdog.ctl top/profile/reload
	$(VPY) -m pwdog.ctl status

geoip:  ## Download the free DB-IP Lite GeoIP databases into geoip/ (no sudo)
	scripts/fetch_geoip.sh geoip
	$(VPY) -c "import maxminddb; [print(p, maxminddb.open_database(p).metadata().database_type) for p in ('geoip/dbip-city-lite.mmdb', 'geoip/dbip-asn-lite.mmdb')]"

notify:  ## Desktop pop-ups for new alerts, in this terminal's session; Ctrl+C stops it
	$(VPY) -m pwdog.notifier --config config/config.json

UNIT_DIR := $(HOME)/.config/systemd/user

install-notifier:  ## Start the notifier with every desktop login (systemd user service, no sudo)
	mkdir -p $(UNIT_DIR)
	sed -e 's|@REPO@|$(CURDIR)|g' -e 's|@CONFIG@|$(NOTIFY_CONFIG)|g' systemd/pwdog-notifier.service.in > $(UNIT_DIR)/pwdog-notifier.service
	systemctl --user daemon-reload
	systemctl --user enable pwdog-notifier.service
	systemctl --user restart pwdog-notifier.service
	systemctl --user --no-pager status pwdog-notifier.service | head -5

uninstall-notifier:  ## Stop and remove the notifier user service
	-systemctl --user disable --now pwdog-notifier.service
	rm -f $(UNIT_DIR)/pwdog-notifier.service
	systemctl --user daemon-reload

logs:  ## Log summary: counts by type, hash-chain check, newest 10 events (logs/)
	$(VPY) -m pwdog.logs stats
	$(VPY) -m pwdog.logs verify
	$(VPY) -m pwdog.logs tail -n 10

score:  ## Score the harness run (notes/harness/run.json) against the sensor log
	$(VPY) scripts/harness.py score notes/harness/run.json notes/harness/sensor.jsonl \
	  | tee notes/harness/results.md

# The installed service logs to the journal: take its JSON lines from the
# start of the run (the manifest's first scenario, minus a minute).
score-service:  ## Score a harness run against the pwdog service's journal (+ local.json if present)
	journalctl -u pwdog -o cat --since "@$$($(VPY) -c 'import json;print(int(min(s["start"] for s in json.load(open("notes/harness/run.json"))["scenarios"]))-60)')" \
	  | grep '^{' > notes/harness/sensor.jsonl
	$(VPY) scripts/harness.py score notes/harness/run.json $(wildcard notes/harness/local.json) \
	  notes/harness/sensor.jsonl | tee notes/harness/results.md

install-service: bpf  ## (sudo) Run the sensor as a hardened systemd service, user pwdog, at boot
	$(VPY) -m pip wheel --quiet --wheel-dir build/wheels .
	$(VPY) scripts/service_config.py config/config.json --admin-uid $$(id -u) > build/service-config.json
	getent group pwdog >/dev/null || sudo groupadd --system pwdog
	id pwdog >/dev/null 2>&1 || sudo useradd --system --gid pwdog --no-create-home \
	  --home-dir /var/lib/pwdog --shell /usr/sbin/nologin pwdog
	sudo usermod --append --groups pwdog $$(id -un)
	sudo install -d -o root -g root -m 0755 $(LIBEXEC)
	sudo install -o root -g pwdog -m 0750 $(BUILD)/pwdog-loader $(LIBEXEC)/pwdog-loader
	sudo setcap cap_bpf,cap_net_admin,cap_perfmon=ep $(LIBEXEC)/pwdog-loader
	sudo $(PY) -m venv --clear $(SERVICE_VENV)
	sudo $(SERVICE_VENV)/bin/pip install --quiet --no-index --find-links build/wheels pwdog
	sudo ln -s -f $(SERVICE_VENV)/bin/pwdog /usr/local/bin/pwdog
	sudo install -d -o root -g pwdog -m 0750 /etc/portwatchdog
	sudo test -e /etc/portwatchdog/config.json || sudo install -o root -g pwdog -m 0640 \
	  build/service-config.json /etc/portwatchdog/config.json
	sudo install -d -o root -g pwdog -m 0750 $(GEOIP_SHARE)
	for db in geoip/*.mmdb; do [ -e "$$db" ] && sudo install -o root -g pwdog -m 0640 "$$db" $(GEOIP_SHARE)/; done; true
	sudo install -o root -g root -m 0644 systemd/pwdog.service /etc/systemd/system/pwdog.service
	sudo systemctl daemon-reload
	sudo systemctl enable pwdog.service
	@# restart, not just start: on a re-install the running sensor must load the new code
	sudo systemctl restart pwdog.service
	sleep 3
	sudo systemctl --no-pager --lines=5 status pwdog.service
	@echo "You were added to the pwdog group: log out and back in once, then plain 'pwdog status' works."

check-sandbox:  ## (sudo) Prove each network-lockdown layer of the service blocks egress (ADR-0023)
	sudo scripts/check_sandbox.sh

uninstall-service:  ## (sudo) Stop and remove the service; keeps /etc/portwatchdog, logs and the pwdog user
	-sudo systemctl disable --now pwdog.service
	sudo rm -f /etc/systemd/system/pwdog.service /usr/local/bin/pwdog
	sudo systemctl daemon-reload
	sudo rm -r -f /opt/pwdog/venv

test-bpf: bpf  ## (sudo) Kernel integration tests in private network namespaces
	sudo $(VPY) -m pytest tests/test_bpf_integration.py -v

clean:  ## Remove build and test leftovers (keeps .venv)
	rm -r -f build dist src/pwdog.egg-info .pytest_cache .ruff_cache
	find src tests -name __pycache__ -type d -prune -exec rm -r -f {} +
