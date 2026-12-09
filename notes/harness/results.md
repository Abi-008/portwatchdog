# Harness results: Phase 10 hardened service and pwdog CLI

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP). The sensor ran as the installed
systemd service (`make install-service`, run by Abi), in `alert_only` mode,
with `/etc/portwatchdog/config.json` made from the repo config by
`scripts/service_config.py`. Same 19 scenarios and lab services as Phase
4-9. Manifest: `run.json`. The sensor log is now the journal: scored with
`scripts/harness.py score` on `journalctl -u pwdog -o cat --since <run start>`
filtered to JSON lines (10041 lines; journald suppressed none).

| scenario | expected | sensor raised | result |
|---|---|---|---|
| slow | slow_scan | slow_scan | PASS |
| frag | syn_scan, tiny_fragment | syn_scan, tiny_fragment | PASS |
| overlap | fragment_overlap | fragment_overlap | PASS |
| syn | syn_scan | syn_scan | PASS |
| fin | fin_scan | fin_scan | PASS |
| null | null_scan | null_scan | PASS |
| xmas | xmas_scan | xmas_scan | PASS |
| ack | ack_scan | ack_scan | PASS |
| maimon | maimon_scan | maimon_scan | PASS |
| connect | syn_scan | syn_scan | PASS |
| invalid | invalid_flags | invalid_flags | PASS |
| dns_axfr | dns_zone_transfer | dns_zone_transfer | PASS |
| dns_any | dns_any_query | dns_any_query | PASS |
| dns_version | dns_version_probe | dns_version_probe | PASS |
| dirb | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | PASS |
| nikto | http_path_sweep, http_recon_path | http_path_sweep, http_recon_path | PASS |
| nse | http_scanner_ua | http_scanner_ua | PASS |
| spoof | http_spoof_header | http_spoof_header | PASS |
| benign | none | none | PASS |

19/19 scenarios passed

## Service checks (step 3)

| check | result |
|---|---|
| Unit file | `systemd-analyze verify systemd/pwdog.service` before the install: only "/opt/pwdog/venv/bin/python is not executable" (expected). After: `enabled`, `active`, NRestarts 0 |
| `systemctl show` | `User=pwdog`, `AmbientCapabilities=cap_net_admin cap_perfmon cap_bpf`, `CapabilityBoundingSet` the same three, `NoNewPrivileges=yes` |
| `started` record | `"capabilities_dropped": true, "uid": 997` (pwdog), `protected` as in Phase 9, socket `/run/pwdog/pwdog.sock` |
| Sensor `/proc/<MainPID>/status` | Uid 997 ×4; CapInh, CapPrm, CapEff, CapAmb all `0000000000000000`; CapBnd `000000c000001000` (the three); NoNewPrivs 1; 2 threads |
| Loader child | `/usr/local/libexec/pwdog/pwdog-loader --iface ens160 ...`, uid 997, CapInh/Prm/Eff/Amb all 0, NoNewPrivs 1. XDP attached (prog id 470) |
| `systemd-analyze security pwdog` | **1.8 OK**. The remaining ✗ items are the three capabilities, AF_NETLINK/UNIX/INET, `@privileged`/`@resources` not denied, no PrivateNetwork/PrivateUsers/IPAddressDeny/DeviceAllow/ProcSubset/RootImage, UMask group-readable (intended) |
| Files | `/etc/portwatchdog` root:pwdog 0750, `config.json` root:pwdog 0640. `/var/log/pwdog`, `/run/pwdog`, `/var/lib/pwdog` pwdog:pwdog 0750; logs 0640; socket 0660. Loader root:pwdog 0750 with the 3 file caps. `/usr/local/bin/pwdog` → `/opt/pwdog/venv/bin/pwdog` |
| Service can't write its config | `config.json` is root-owned and only group-readable, and in the service's mount namespace `/` is `ro` (only `/var/log/pwdog` etc. are `rw`), from `/proc/<pid>/mountinfo` |
| Group members can't write logs/config | `sg pwdog -c 'echo x >> …'`: Permission denied for both |
| CLI as abi (via `sg pwdog`, since the new group needs a re-login) | `pwdog status` (with the enforcement line), `top`, `blocks`, `ping`, `logs stats`, `logs verify` ("OK: 63 rows, chain intact"), `profiles list` (10.10.10.20 high, 100.0, 57, verified) all work. `pwdog block` → refused "sensor is in alert_only mode" |
| After the harness | status: packets 51065, flows 7704, alerts 57, 1 high-risk profile, would_block 1, blocks 0 |

## Reload and process protection (step 5)

| check | result |
|---|---|
| `pwdog reload` (abi, admin uid) | "reloaded: applied nothing; needs restart: nothing"; journal `config_reload` by "uid 1000 pid …" ok true |
| `kill -TERM` / `kill -HUP` the sensor as abi | "Operation not permitted"; same for the loader child. Service still active, same MainPID |
| `systemctl reload/stop pwdog` as abi | Refused by polkit (no sudo) |

### Needs sudo: for Abi to check

1. `sudo systemctl reload pwdog`: the journal shows `config_reload` by "SIGHUP".
2. `sudo systemctl restart pwdog`: back in a few seconds, a new XDP prog id, `started` with `capabilities_dropped: true`, `pwdog status` answers.
3. `sudo kill -9 $(systemctl show -p MainPID --value pwdog)`: `Restart=on-failure` restarts it within about 5 s, and the stale socket is replaced.
4. `sudo reboot`: after login, `systemctl is-active pwdog` gives `active` (the unit is enabled).
5. After merging, run `make install-service` again so `/opt/pwdog` picks up the two fixes below. It keeps the existing `/etc/portwatchdog/config.json`.

## Lab findings fixed

**`pwdog` printed a traceback for users not yet in the `pwdog` group.**
`make install-service` adds the operator to the group, but that only
applies after logging in again. Until then every `pwdog` command died with
`PermissionError: … '/etc/portwatchdog/config.json'` from `stat()`. It now
prints what is wrong: log out and back in once, and meanwhile use
`sg pwdog -c 'pwdog <cmd>'` or sudo. Unknown commands are now rejected
before the config is read. That also fixes `test_unknown_command_and_help`,
which failed on a machine with the service installed. Commit ab3931c.
Test: `test_user_outside_the_pwdog_group_gets_advice_not_a_traceback`.

**`--alerts-only` still printed one `verified` record per inbound TCP
connection, and the service's stdout is the journal.** 9981 of the 10041
journal lines in this run were `verified`; 57 were alerts. The logger
already keeps these out of the database unless `raw_events` is set. Beyond
the noise, about 10k handshakes in 30 s reach journald's default rate limit
(RateLimitBurst 10000 per 30 s). journald then drops the unit's alert lines
too, for the rest of the interval. The alerts would still be in `logs.db`,
but not in the journal. With `--alerts-only` the record now goes to the
logger only. Commit facfec3.
Test: `test_alerts_only_keeps_per_connection_records_off_stdout`.

Tests after both fixes: 384 passed, 32 skipped (also under `sg pwdog`);
ruff clean. `make test-bpf` needs sudo and was not run.

The service is left installed, enabled and running in `alert_only`.
