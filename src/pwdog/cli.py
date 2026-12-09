"""`pwdog`: the one command for operating PortWatchdog (Phase 10).

    pwdog status | top | profile IP | blocks          ask the running sensor
    pwdog block IP [--ttl S] | unblock IP | --all     enforcement (admin)
    pwdog reload | resume | ping                      control (admin for reload/resume)
    pwdog logs tail|query|stats|verify ...            the event log (read-only)
    pwdog profiles list|show IP                       saved attacker profiles
    pwdog notify                                      desktop pop-ups (run as you)
    pwdog run                                         the sensor itself (the service runs this)

The v1 CLI was an "exec manager" that shelled out to `portwall block-ip <IP>`
with root. This one never runs another program: every operator command is a
JSON request over the sensor's control socket (ADR-0019), which checks the
caller's uid with SO_PEERCRED. Reading logs and profiles opens files
read-only. So the CLI needs no privilege of its own: being in the `pwdog`
group (or root) is what lets you reach the socket and the logs.

Which config: --config, else $PWDOG_CONFIG, else the installed service's
/etc/portwatchdog/config.json if there is one, else ./config/config.json
(running from the repo during development).
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

from pwdog import __version__
from pwdog.config_manager import DEFAULT_PATH

DEV_PATH = Path("config/config.json")
CTL_COMMANDS = {"status", "top", "profile", "blocks", "block", "unblock", "reload", "resume", "ping"}  # fmt: skip  # noqa: E501
OTHER_COMMANDS = {"logs", "profiles", "notify", "run"}
USAGE = __doc__.split("\n\n")[1]
NO_ACCESS = (
    "pwdog: permission denied: {path}\n"
    "The service's config, logs and socket are readable only by root and the "
    "'pwdog' group.\n"
    "If `make install-service` just added you to that group, log out and back "
    "in once.\nUntil then: sg pwdog -c 'pwdog {cmd}'   (or: sudo pwdog {cmd})"
)


def find_config(explicit: str | None = None, env: dict[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    if explicit:
        return Path(explicit)
    if env.get("PWDOG_CONFIG"):
        return Path(env["PWDOG_CONFIG"])
    if DEFAULT_PATH.exists():
        return DEFAULT_PATH
    return DEV_PATH


def log_dir(config: Path) -> Path:
    """logging.dir from the config, without failing on unrelated config problems."""
    try:
        raw = json.loads(config.read_text())
        value = raw["logging"]["dir"]
        if isinstance(value, str) and value and "\0" not in value:
            return Path(value)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return Path("logs")


def _split(argv: list[str]) -> tuple[str | None, list[str]]:
    """Pull a leading --config out; everything else goes to the subcommand."""
    config = None
    rest = list(argv)
    while rest and rest[0].startswith("--config"):
        opt = rest.pop(0)
        if "=" in opt:
            config = opt.split("=", 1)[1]
        elif rest:
            config = rest.pop(0)
        else:
            raise SystemExit("pwdog: --config needs a path")
    return config, rest


def main(argv: list[str] | None = None) -> int:
    explicit, rest = _split(sys.argv[1:] if argv is None else argv)
    if not rest or rest[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0 if rest else 2
    if rest[0] in ("--version", "version"):
        print(f"pwdog {__version__}")
        return 0
    if rest[0] not in CTL_COMMANDS | OTHER_COMMANDS:
        # Before resolving the config: a typo shouldn't depend on file access.
        print(f"pwdog: unknown command {rest[0]!r}\n\n{USAGE}", file=sys.stderr)
        return 2
    try:
        return _dispatch(explicit, rest)
    except PermissionError as exc:
        # Lab finding (Phase 10): an operator not yet in the pwdog group (a new
        # group applies only after logging in again) got a raw traceback from
        # every command. Say what is wrong and how to get access.
        where = exc.filename or str(DEFAULT_PATH)
        print(NO_ACCESS.format(path=where, cmd=" ".join(rest)), file=sys.stderr)
        return 1


def _dispatch(explicit: str | None, rest: list[str]) -> int:
    config = find_config(explicit)
    cmd, args = rest[0], rest[1:]
    # Imports are per command: `pwdog status` shouldn't load the sensor.
    target: Callable[[list[str]], int]
    if cmd in CTL_COMMANDS:
        from pwdog import ctl

        return ctl.main(["--config", str(config), cmd, *args])
    if cmd == "logs":
        from pwdog import logs

        target, args = logs.main, ["--dir", str(log_dir(config)), *args]
    elif cmd == "profiles":
        from pwdog import profiles

        target, args = profiles.main, ["--dir", str(log_dir(config)), *args]
    elif cmd == "notify":
        from pwdog import notifier

        target, args = notifier.main, ["--config", str(config), *args]
    elif cmd == "run":
        from pwdog import sensor

        target, args = sensor.main, ["--config", str(config), *args]
    else:
        print(f"pwdog: unknown command {cmd!r}\n\n{USAGE}", file=sys.stderr)
        return 2
    return target(args)


if __name__ == "__main__":
    sys.exit(main())
