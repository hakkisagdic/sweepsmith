"""`sweepsmith apply` subcommand: re-verify plan candidates and quarantine on same volume."""

from __future__ import annotations

import argparse
import math
import os
import sys
import time
from pathlib import Path

from sweepsmith.commands.scan import _resolve_home, _resolve_state_dir
from sweepsmith.config import load_machine_config
from sweepsmith.engine import resolve_scan_roots
from sweepsmith.exclude import (
    ExcludeFileError,
    add_exclude_argument,
    exclude_from_args,
    report_exclude_error,
)
from sweepsmith.inuse import (
    InUseChecker,
    add_lsof_timeout_argument,
    lsof_timeout_from_args,
)
from sweepsmith.model import ScanContext
from sweepsmith.quarantine import (
    DEFAULT_MAX_GB,
    PlanLoadError,
    QuarantineLockError,
    apply_plan,
    format_apply_json,
    format_apply_text,
    load_plan_entries,
)
from sweepsmith.rules import resolve_rules
from sweepsmith.run import Runner

COMMAND_NAME = "apply"
COMMAND_HELP = (
    "Re-verify a JSON plan and quarantine eligible items on the same volume "
    "(dry-run by default; pass --yes to execute)."
)


def _positive_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid number: {raw!r}") from exc
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(
            f"must be a finite number > 0, got {raw!r}"
        )
    return value


def run_apply(args: argparse.Namespace) -> int:
    """Execute the apply subcommand (dry-run by default; `--yes` quarantines items)."""
    if args.plan == "-":
        raw_plan = sys.stdin.read()
        source = "<stdin>"
    else:
        plan_path = Path(args.plan)
        try:
            raw_plan = plan_path.read_text(encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"cannot read plan file {plan_path}: {exc}\n")
            return 2
        source = str(plan_path)

    try:
        entries = load_plan_entries(raw_plan, source=source)
    except PlanLoadError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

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

    loaded_rules = resolve_rules(args.rules)
    if args.rules and loaded_rules.errors:
        for message in loaded_rules.errors:
            sys.stderr.write(f"{message}\n")
        return 2
    warnings.extend(loaded_rules.errors)

    roots = resolve_scan_roots(args.roots, machine)
    runner = Runner(timeout=machine.command_timeout_seconds)
    inuse = InUseChecker(
        runner,
        home=home,
        roots=roots,
        lsof_timeout=lsof_timeout_from_args(args, machine),
    )
    try:
        exclude = exclude_from_args(args, home, machine)
    except ExcludeFileError as exc:
        return report_exclude_error(exc)
    ctx = ScanContext(
        roots=roots,
        rules=loaded_rules.rules,
        machine=machine,
        runner=runner,
        inuse=inuse,
        now=time.time(),
        home=home,
        state_dir=state_dir,
        env=dict(os.environ),
        warnings=warnings,
        machine_config_path=machine_path,
        exclude=exclude,
    )

    try:
        result = apply_plan(
            entries,
            ctx=ctx,
            yes=bool(args.yes),
            max_gb=args.max_gb,
        )
    except QuarantineLockError as exc:
        sys.stderr.write(f"refused: {exc}\n")
        return 1
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2

    output = format_apply_json(result) if args.json else format_apply_text(result)
    sys.stdout.write(output)
    return result.exit_code


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith apply`."""
    parser.add_argument(
        "--plan",
        required=True,
        metavar="FILE",
        help="Path to JSON plan produced by `sweepsmith plan --json` (or '-' for stdin).",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Execute the quarantine moves (without --yes, runs as dry-run).",
    )
    parser.add_argument(
        "--max-gb",
        type=_positive_float,
        default=DEFAULT_MAX_GB,
        metavar="N",
        help=f"Maximum GiB to move in one run (default: {DEFAULT_MAX_GB:g}).",
    )
    parser.add_argument(
        "--root",
        action="append",
        dest="roots",
        metavar="PATH",
        help="Root directory to scan for re-verification (repeatable; defaults to machine.toml roots or cwd).",
    )
    parser.add_argument(
        "--machine",
        metavar="FILE",
        help="Path to machine.toml (overrides ~/.config/sweepsmith/machine.toml).",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory used for quarantine storage and lockfile.",
    )
    parser.add_argument(
        "--rules",
        metavar="FILE",
        help="Rules TOML file, or the name of a bundled pack (e.g. agent-factory), instead of the default rules.",
    )
    parser.add_argument(
        "--home",
        metavar="DIR",
        help="Override home directory used for built-in protection and defaults.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON result to stdout instead of human-readable text.",
    )
    add_exclude_argument(parser)
    add_lsof_timeout_argument(parser)
    parser.set_defaults(func=run_apply)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_apply"]
