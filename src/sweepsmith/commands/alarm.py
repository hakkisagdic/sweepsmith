"""`sweepsmith alarm` subcommand for 24-hour free-space loss alerts."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

from sweepsmith.config import load_machine_config
from sweepsmith.history import (
    evaluate_alarm,
    format_alarm_json,
    format_alarm_text,
    parse_utc_timestamp,
)
from sweepsmith.run import Runner

COMMAND_NAME = "alarm"
COMMAND_HELP = "Check 24h free-space loss against threshold and notify once per day."


def _resolve_home(cli_home: str | None) -> Path:
    if cli_home:
        return Path(cli_home)
    env_home = os.environ.get("SWEEPSMITH_HOME")
    if env_home:
        return Path(env_home)
    return Path.home()


def _resolve_state_dir(cli_state_dir: str | None, home: Path) -> Path:
    if cli_state_dir:
        return Path(cli_state_dir)
    env_state = os.environ.get("SWEEPSMITH_STATE_DIR")
    if env_state:
        return Path(env_state)
    return home / ".local" / "state" / "sweepsmith"


def run_alarm(args: argparse.Namespace) -> int:
    """Execute the alarm subcommand and write text or JSON output to stdout."""
    home = _resolve_home(args.home)
    state_dir = _resolve_state_dir(args.state_dir, home)
    warnings: list[str] = []

    machine_path = Path(args.machine) if args.machine else None
    machine = load_machine_config(
        machine_path,
        home=home,
        warnings=warnings,
        warn_missing=bool(args.machine),
    )

    parsed_now: datetime | None = None
    if args.now:
        parsed_now = parse_utc_timestamp(args.now)
        if parsed_now is None:
            sys.stderr.write(f"invalid --now timestamp {args.now!r}\n")
            return 2

    disk_path = Path(args.disk_path) if args.disk_path else home
    report = evaluate_alarm(
        state_dir=state_dir,
        machine=machine,
        runner=Runner(),
        limit_gb=args.limit_gb,
        current_free_bytes=args.free_bytes,
        disk_path=disk_path,
        now=parsed_now,
        warnings=warnings,
    )
    output = format_alarm_json(report) if args.json else format_alarm_text(report)
    sys.stdout.write(output)
    return 0


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith alarm`."""
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON alarm report to stdout instead of text.",
    )
    parser.add_argument(
        "--machine",
        metavar="FILE",
        help="Path to machine.toml (overrides ~/.config/sweepsmith/machine.toml).",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory for scans and alarm state.",
    )
    parser.add_argument(
        "--home",
        metavar="DIR",
        help="Override home directory for config and default disk path.",
    )
    parser.add_argument(
        "--limit-gb",
        type=float,
        help="Override 24h free-space drop threshold in GB (defaults to machine.toml).",
    )
    parser.add_argument(
        "--free-bytes",
        type=int,
        help="Override current free bytes (useful for testing).",
    )
    parser.add_argument(
        "--disk-path",
        metavar="PATH",
        help="Path passed to `df -kP` when snapshots omit free_bytes.",
    )
    parser.add_argument(
        "--now",
        metavar="ISO_UTC",
        help="Override current UTC timestamp (ISO-8601) for alarm checks.",
    )
    parser.set_defaults(func=run_alarm)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_alarm"]
