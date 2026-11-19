"""Read-only `sweepsmith history` subcommand."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import date
from pathlib import Path

from sweepsmith.config import load_machine_config
from sweepsmith.history import (
    build_history_report,
    format_history_json,
    format_history_text,
)
from sweepsmith.trashinfo import measure_trash

COMMAND_NAME = "history"
COMMAND_HELP = "Show daily category totals, growth report, and Trash size advice."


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


def run_history(args: argparse.Namespace) -> int:
    """Execute the history subcommand and write text or JSON output to stdout."""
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

    end_date: date | None = None
    if args.end_date:
        try:
            end_date = date.fromisoformat(args.end_date)
        except ValueError as exc:
            sys.stderr.write(f"invalid --end-date {args.end_date!r}: {exc}\n")
            return 2

    trash_report = measure_trash(
        args.trash_dir,
        home=home,
        threshold_gb=machine.trash_advice_gb,
    )
    report = build_history_report(
        state_dir / "scans",
        days=args.days,
        end_date=end_date,
        trash_report=trash_report,
        warnings=warnings,
    )
    output = format_history_json(report) if args.json else format_history_text(report)
    sys.stdout.write(output)
    return 0


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith history`."""
    parser.add_argument(
        "--days",
        type=int,
        default=7,
        help="Number of days to show in the history table (default: 7).",
    )
    parser.add_argument(
        "--end-date",
        metavar="YYYY-MM-DD",
        help="Final calendar date (UTC) of the report window.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON history report to stdout instead of text.",
    )
    parser.add_argument(
        "--machine",
        metavar="FILE",
        help="Path to machine.toml (overrides ~/.config/sweepsmith/machine.toml).",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory containing scans/ snapshots.",
    )
    parser.add_argument(
        "--home",
        metavar="DIR",
        help="Override home directory for config and Trash defaults.",
    )
    parser.add_argument(
        "--trash-dir",
        metavar="DIR",
        help="Override Trash directory path (defaults to <home>/.Trash).",
    )
    parser.set_defaults(func=run_history)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_history"]
