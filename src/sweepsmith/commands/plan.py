"""Read-only `sweepsmith plan` subcommand (dry-run of actionable candidates)."""

from __future__ import annotations

import argparse
import json
import math
import os
import shlex
import sys
import time
from collections.abc import Collection, Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sweepsmith.config import load_machine_config
from sweepsmith.engine import category_for_kind, resolve_scan_roots, scan_all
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
from sweepsmith.model import ActionSpec, Item, ScanContext, Verdict
from sweepsmith.report import REPORT_CATEGORIES, SCHEMA_VERSION, format_bytes
from sweepsmith.rules import resolve_rules
from sweepsmith.run import Runner

COMMAND_NAME = "plan"
COMMAND_HELP = (
    "List actionable candidates as a read-only dry-run plan (no changes are made)."
)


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


def item_category(item: Item) -> str:
    """Resolve the report category for an item."""
    cat = item.category or category_for_kind(item.kind)
    return cat if cat in REPORT_CATEGORIES else "other"


def filter_plan_items(
    items: Iterable[Item],
    *,
    categories: Collection[str] | None = None,
    min_age_days: float | None = None,
    min_size_mb: float | None = None,
) -> list[Item]:
    """Filter scanned items to actionable candidates in deterministic size-desc order."""
    category_set = frozenset(categories) if categories else None
    min_bytes = int(min_size_mb * 1024 * 1024) if min_size_mb is not None else None

    planned: list[Item] = []
    for item in items:
        if item.verdict != Verdict.CANDIDATE or str(item.action.kind) == "report":
            continue
        if category_set is not None and item_category(item) not in category_set:
            continue
        if min_age_days is not None and item.age_days < min_age_days:
            continue
        if min_bytes is not None and item.size_bytes < min_bytes:
            continue
        planned.append(item)

    planned.sort(key=lambda it: (-it.size_bytes, it.path, it.id))
    return planned


def build_plan_dict(
    items: Iterable[Item],
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build the JSON-serializable plan payload."""
    item_tuple = tuple(items)
    ts = generated_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    total_bytes = sum(it.size_bytes for it in item_tuple)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": ts,
        "plan": [it.to_dict(category=item_category(it)) for it in item_tuple],
        "total_bytes": total_bytes,
        "total_items": len(item_tuple),
    }


def format_plan_json(
    items: Iterable[Item],
    *,
    generated_at: str | None = None,
    indent: int = 2,
) -> str:
    """Render planned items as formatted JSON."""
    payload = build_plan_dict(items, generated_at=generated_at)
    return json.dumps(payload, indent=indent, sort_keys=False) + "\n"


def _format_action(action: ActionSpec) -> str:
    kind = str(action.kind)
    if kind == "command" and action.argv:
        return f"{kind} ({shlex.join(action.argv)})"
    return kind


def format_plan_text(
    items: Iterable[Item],
    *,
    generated_at: str | None = None,
    warnings: Sequence[str] = (),
) -> str:
    """Render planned items as human-readable dry-run text."""
    item_tuple = tuple(items)
    ts = generated_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines: list[str] = [
        f"sweepsmith plan (dry-run; no changes are made) - {ts}",
    ]

    if warnings:
        lines.append("")
        lines.append(f"Warnings ({len(warnings)}):")
        for warning in warnings:
            lines.append(f"  - {warning}")

    lines.append("")
    if not item_tuple:
        lines.append("  (none)")
    else:
        for item in item_tuple:
            action_label = _format_action(item.action)
            undo_text = item.undo if item.undo else "none"
            lines.append(
                f"  [{action_label}] {format_bytes(item.size_bytes)} "
                f"{item.age_days:.1f}d {item.path} (undo: {undo_text})"
            )

    total_items = len(item_tuple)
    total_bytes = sum(it.size_bytes for it in item_tuple)
    item_word = "item" if total_items == 1 else "items"
    lines.append("")
    lines.append(
        f"Plan summary: {total_items} {item_word}, {format_bytes(total_bytes)} "
        "reclaimable (dry-run; no changes were made)."
    )
    return "\n".join(lines) + "\n"


def run_plan(args: argparse.Namespace) -> int:
    """Execute the read-only plan subcommand and write text or JSON output to stdout."""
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
    )

    scanned = scan_all(ctx)
    planned = filter_plan_items(
        scanned,
        categories=args.categories,
        min_age_days=args.min_age_days,
        min_size_mb=args.min_size_mb,
    )
    output = (
        format_plan_json(planned)
        if args.json
        else format_plan_text(planned, warnings=ctx.warnings)
    )
    sys.stdout.write(output)
    if args.json and inuse.timeout_warning:
        # The JSON plan has no warnings key, and an empty plan needs its reason.
        sys.stderr.write(f"{inuse.timeout_warning}\n")
    return 0


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith plan`."""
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
        help="Emit JSON plan to stdout instead of human-readable text.",
    )
    parser.add_argument(
        "--machine",
        metavar="FILE",
        help="Path to machine.toml (overrides ~/.config/sweepsmith/machine.toml).",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory used for built-in protection and job records.",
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
        "--category",
        action="append",
        dest="categories",
        choices=REPORT_CATEGORIES,
        metavar="NAME",
        help=(
            "Filter planned items by category (repeatable; one of: "
            + ", ".join(REPORT_CATEGORIES)
            + ")."
        ),
    )
    parser.add_argument(
        "--min-age-days",
        type=_non_negative_float,
        default=None,
        metavar="N",
        help="Extra minimum age filter in days applied on top of rule thresholds.",
    )
    parser.add_argument(
        "--min-size-mb",
        type=_non_negative_float,
        default=None,
        metavar="N",
        help="Extra minimum size filter in MiB applied on top of rule thresholds.",
    )
    add_exclude_argument(parser)
    add_lsof_timeout_argument(parser)
    parser.set_defaults(func=run_plan)


__all__ = [
    "COMMAND_HELP",
    "COMMAND_NAME",
    "build_plan_dict",
    "filter_plan_items",
    "format_plan_json",
    "format_plan_text",
    "item_category",
    "register",
    "run_plan",
]
