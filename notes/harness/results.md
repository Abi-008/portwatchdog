# Harness results: Phase 7 desktop notifier

Run 2026-12-09 from pwdog-attacker (Kali, 10.10.10.20) against pwdog-dev
(10.10.10.10, `ens160`, native XDP), sensor in `alert_only` mode with the
default config (`make run-log`, fresh `logs/`), notifier started with
`make notify` in the desktop session (GNOME on Ubuntu 24.04, PipeWire).
`dbus-monitor "interface='org.freedesktop.Notifications',member='Notify'"`
recorded every pop-up. Same 19 scenarios and lab services as Phase 4-6.
Manifest: `run.json`. Scored with `make score`; the harness was driven
from pwdog-dev over SSH. (The sensor kept running for the service test
below, so `sensor.jsonl` has a few later alerts outside every scenario
window; they do not affect the score.)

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

## Notifier checks

The 19 scenarios produced 57 alerts and 2 reputation changes. They became
**6 pop-ups** (each Notify call appears twice in the monitor: once from
notify-send and once relayed by a session proxy, `:1.42`):

| wall (s, -1796789000) | urgency | summary | body |
|---|---|---|---|
| 319.3 | normal | Slow scan from 10.10.10.20 | 8 ports (1001, 1002, 1004, 1007, 1008, …) · medium severity · address unverified · threat score 30 |
| 319.4 | normal | 10.10.10.20 is now medium risk | threat score 30 · address unverified |
| 397.4 | critical | Tiny-fragment evasion from 10.10.10.20 | 1 port (554) · high severity · address unverified · threat score 90 |
| 397.5 | critical | 10.10.10.20 is now high risk | threat score 90 · address unverified |
| 457.5 | normal | 10.10.10.20: still scanning | 50 more alerts: Tiny-fragment evasion, SYN scan, Overlapping-fragment evasion, FIN scan, NULL scan |
| 517.6 | normal | 10.10.10.20: still scanning | 4 more alerts: Probe for sensitive web paths, Scanner User-Agent, Spoofed client-IP header |

| check | result |
|---|---|
| Grouping | First alert per source shown, then one "still scanning" summary per 60 s (`source_cooldown`) listing up to 5 types. 57 alerts in about 160 s gave 4 alert pop-ups |
| Rate cap | Never more than 4 pop-ups in any 60 s, under `max_per_minute` 6, so no "alert storm" notice was needed |
| Rise to high | Shown (critical) at 397.5, together with the alert that caused it |
| Safe text | 0 of 6 pop-ups contain an HTTP path, User-Agent, header value or `reason` text: only type names, port numbers, severity, identity and score |
| Urgency | Every high-severity pop-up and the rise to high carry urgency byte 2 (critical); all others byte 1 (normal) |
| Sound | `paplay` is not installed on Ubuntu 24.04 (PipeWire); `pw-play` and `/usr/share/sounds/freedesktop/stereo/dialog-warning.oga` are. Lab fix below; afterwards `pw-play dialog-warning.oga` was seen running on a critical pop-up |
| Restart | Notifier stopped and restarted on the same `logs.db`: 0 new Notify calls (it starts after the newest row; `--from-start` replays on request) |
| systemd user service | `make install-notifier`: `active (running)` as `pwdog-notifier.service` under `app.slice`. A Kali `hping3 -S -F` raised `invalid_flags` and the service showed "Impossible TCP flags from 10.10.10.20 / 1 port (81) · high severity · address verified · threat score 100" (critical, with sound); the SYN scan right after was grouped into "still scanning: 4 more alerts: SYN scan" 60 s later. `make uninstall-notifier`: `inactive`, unit `not-found`, unit file and wants-link removed, no process left |
| No desktop | `DBUS_SESSION_BUS_ADDRESS` unset, `XDG_RUNTIME_DIR=/nonexistent`: logs "no desktop session bus; printing alerts here instead", then prints JSON lines (`{"notify": ..., "body": ..., "urgency": ...}`) |

## Lab finding fixed

**No sound on the target platform.** The notifier looked only for
`paplay`, which comes from `pulseaudio-utils`. Ubuntu 24.04 Desktop runs
PipeWire and ships `pw-play` (`pipewire-bin`) but not `paplay`, so the
high-severity sound was silently off. It now uses the first of `paplay`,
`pw-play`. Test: `test_pipewire_desktop_without_paplay_uses_pw_play`.

## Observation (not changed)

A high-severity alert that arrives inside a source's 60 s cooldown (here
the spoofed `X-Forwarded-For`) is folded into the next "still scanning"
summary at normal urgency, without sound. This is the cooldown working as
designed (the source was already shown as high risk at 397.5), but a new
high-severity *type* could reasonably break through the cooldown. Left as a
decision for Phase 7 review.
