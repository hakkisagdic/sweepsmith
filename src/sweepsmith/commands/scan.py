"""Read-only `sweepsmith scan` subcommand."""

from __future__ import annotations

import argparse
import math
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from sweepsmith.config import load_machine_config
from sweepsmith.engine import resolve_scan_roots, scan_all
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
from sweepsmith.model import DEFAULT_SCAN_JOBS, ScanContext
from sweepsmith.report import (
    build_report,
    format_bytes,
    format_json,
    format_ndjson,
    format_text,
)
from sweepsmith.rules import resolve_rules
from sweepsmith.run import Runner
from sweepsmith.statefiles import make_private_dir, open_private

COMMAND_NAME = "scan"
COMMAND_HELP = "Scan roots read-only and print a text or JSON report."
_GIB = 1024**3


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


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {raw!r}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(
            f"must be an integer >= 1, got {raw!r}"
        )
    return value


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


def run_scan(args: argparse.Namespace) -> int:
    """Execute the scan subcommand and write text or JSON output to stdout."""
    if args.json and getattr(args, "ndjson", False):
        sys.stderr.write("--json and --ndjson are mutually exclusive\n")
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
    now = time.time()
    jobs = getattr(args, "jobs", DEFAULT_SCAN_JOBS)
    budget_seconds = getattr(args, "budget_seconds", None)
    deadline = (
        time.monotonic() + budget_seconds if budget_seconds is not None else None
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
        now=now,
        home=home,
        state_dir=state_dir,
        env=dict(os.environ),
        warnings=warnings,
        machine_config_path=machine_path,
        exclude=exclude,
        deadline=deadline,
        jobs=jobs,
        serial=bool(getattr(args, "serial", False)),
    )

    items = scan_all(ctx)
    report = build_report(
        items,
        roots=ctx.roots,
        warnings=ctx.warnings,
        timings=ctx.timings,
        not_scanned=len(ctx.not_scanned),
    )
    json_output = format_json(report)

    if args.save:
        scans_dir = state_dir / "scans"
        make_private_dir(scans_dir)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        snapshot_path = scans_dir / f"scan-{stamp}.json"
        with open_private(snapshot_path, "w") as fh:
            fh.write(json_output)

    if args.json:
        output = json_output
    elif getattr(args, "ndjson", False):
        output = format_ndjson(report)
    else:
        output = format_text(report)
    sys.stdout.write(output)

    fail_on_partial = bool(getattr(args, "fail_on_partial", False))
    if fail_on_partial and report.summary["not_scanned"] > 0:
        sys.stderr.write(
            f"partial scan: {report.summary['not_scanned']} path(s) not scanned\n"
        )
        return 5

    fail_over_gb = getattr(args, "fail_over_gb", None)
    if fail_over_gb is not None:
        candidate_bytes = report.summary["candidate_bytes"]
        limit_bytes = fail_over_gb * _GIB
        if candidate_bytes > limit_bytes:
            sys.stderr.write(
                f"candidate bytes {format_bytes(candidate_bytes)} "
                f"exceed limit {format_bytes(round(limit_bytes))}\n"
            )
            return 3
    return 0


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith scan`."""
    parser.add_argument(
        "--root",
        action="append",
        dest="roots",
        metavar="PATH",
        help="Root directory to scan (repeatable; defaults to machine.toml roots or cwd).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON report to stdout instead of human-readable text.",
    )
    parser.add_argument(
        "--ndjson",
        action="store_true",
        help="Stream one JSON object per line (meta, items, summary) instead of text.",
    )
    parser.add_argument(
        "--machine",
        metavar="FILE",
        help="Path to machine.toml (overrides ~/.config/sweepsmith/machine.toml).",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Save JSON snapshot under <state-dir>/scans/.",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory for --save snapshots.",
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
        "--fail-over-gb",
        type=_positive_float,
        default=None,
        metavar="N",
        help="Exit with code 3 if candidate bytes exceed N GiB (N > 0).",
    )
    parser.add_argument(
        "--jobs",
        type=_positive_int,
        default=DEFAULT_SCAN_JOBS,
        metavar="N",
        help=f"Parallel du batch worker count (integer >= 1; default {DEFAULT_SCAN_JOBS}).",
    )
    parser.add_argument(
        "--budget-seconds",
        type=_positive_float,
        default=None,
        metavar="N",
        help="Soft scan time budget in seconds (> 0); unvisited paths are marked not_scanned.",
    )
    parser.add_argument(
        "--fail-on-partial",
        action="store_true",
        help="Exit with code 5 if --budget-seconds leaves any paths not scanned.",
    )
    parser.add_argument(
        "--serial",
        action="store_true",
        help="Run providers one after another instead of concurrently (same results).",
    )
    add_exclude_argument(parser)
    add_lsof_timeout_argument(parser)
    parser.set_defaults(func=run_scan)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_scan"]
