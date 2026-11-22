"""`sweepsmith purge` subcommand: gated permanent cleanup inside quarantine only."""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

from sweepsmith.commands.scan import _resolve_home, _resolve_state_dir
from sweepsmith.config import load_machine_config
from sweepsmith.exclude import (
    ExcludeFileError,
    add_exclude_argument,
    exclude_from_args,
    report_exclude_error,
)
from sweepsmith.quarantine import (
    DEFAULT_PURGE_HOURS,
    PurgeDisabledError,
    QuarantineLockError,
    format_purge_json,
    format_purge_text,
    purge_quarantine,
)

COMMAND_NAME = "purge"
COMMAND_HELP = (
    "Permanently remove expired entries inside the quarantine directory "
    "(disabled by default)."
)


def _non_negative_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid number: {raw!r}") from exc
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError(
            f"must be a finite number >= 0, got {raw!r}"
        )
    return value


def run_purge(args: argparse.Namespace) -> int:
    """Execute gated purge. Exit codes: 0 ok, 1 refused, 2 disabled or bad args."""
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

    enabled = bool(machine.purge_enabled) or bool(args.i_know_purge_deletes)
    if not enabled:
        sys.stderr.write(
            "purge is disabled by default; set purge_enabled = true in machine.toml "
            "or pass --i-know-purge-deletes to permanently remove quarantined entries\n"
        )
        return 2

    try:
        exclude = exclude_from_args(args, home, machine)
    except ExcludeFileError as exc:
        return report_exclude_error(exc)

    try:
        result = purge_quarantine(
            state_dir=state_dir,
            older_than_hours=args.older_than_hours,
            enabled=True,
            target_dir=args.dir,
            home=home,
            exclude=exclude,
        )
    except PurgeDisabledError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    except QuarantineLockError as exc:
        sys.stderr.write(f"refused: {exc}\n")
        return 1
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    if args.json:
        sys.stdout.write(format_purge_json(result))
    else:
        if result.results or result.ok:
            sys.stdout.write(format_purge_text(result))
        if not result.ok and result.message:
            sys.stderr.write(result.message + "\n")
    return 0 if result.ok else 1


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith purge`."""
    parser.add_argument(
        "--older-than-hours",
        type=_non_negative_float,
        default=DEFAULT_PURGE_HOURS,
        metavar="N",
        help=f"Purge entries older than N hours (default: {DEFAULT_PURGE_HOURS:g}).",
    )
    parser.add_argument(
        "--i-know-purge-deletes",
        action="store_true",
        help="Explicitly confirm permanent removal of expired quarantine entries.",
    )
    parser.add_argument(
        "--dir",
        metavar="PATH",
        help="Optional quarantine directory or batch path scope (must resolve inside quarantine).",
    )
    parser.add_argument(
        "--machine",
        metavar="FILE",
        help="Path to machine.toml (overrides ~/.config/sweepsmith/machine.toml).",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory containing quarantine storage.",
    )
    parser.add_argument(
        "--home",
        metavar="DIR",
        help="Override home directory used for config and defaults.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON result to stdout instead of human-readable text.",
    )
    add_exclude_argument(parser)
    parser.set_defaults(func=run_purge)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_purge"]
