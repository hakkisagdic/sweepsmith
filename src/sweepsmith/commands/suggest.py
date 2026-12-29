"""`sweepsmith suggest`: one numbered list of what could go, for a person to answer."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from sweepsmith.answers import AnswerError, Store, waiting_list
from sweepsmith.commands.scan import _positive_float, _positive_int, _resolve_home, _resolve_state_dir
from sweepsmith.config import MachineConfig, default_machine_config_path, load_machine_config
from sweepsmith.engine import resolve_scan_roots, scan_all
from sweepsmith.exclude import (
    ExcludeFileError,
    add_exclude_argument,
    exclude_from_args,
    parse_exclude_lines,
    report_exclude_error,
)
from sweepsmith.inuse import InUseChecker, add_lsof_timeout_argument, lsof_timeout_from_args
from sweepsmith.messages import DEFAULT_MAX_LINES, LANGUAGES, full_text, short_text
from sweepsmith.model import Item, ScanContext
from sweepsmith.molelist import MolePath, read_mole
from sweepsmith.neversuggest import NeverGuard
from sweepsmith.proposals import (
    InventoryError,
    Proposal,
    from_inventory,
    from_mac,
    from_mole,
    from_scan,
    is_mac,
)
from sweepsmith.rules import resolve_rules
from sweepsmith.run import Runner
from sweepsmith.suggest import GIB, Judge, SuggestionList, list_id_of
from sweepsmith.trashinfo import measure_trash

COMMAND_NAME = "suggest"
COMMAND_HELP = (
    "List what could be removed, with the real gain, the effect and the way back. "
    "Removes nothing; `sweepsmith answer` acts on the numbers a person picks."
)
DEFAULT_BUDGET_SECONDS = 1800.0
LARGE_SHOWN = 10


class SetupError(ValueError):
    """Raised when the machine's settings cannot be read as written."""


def build_context(args: argparse.Namespace) -> tuple[ScanContext, NeverGuard]:
    """Settings for `suggest` and `answer`. Here a setting that is not understood stops the run:
    falling back to defaults could drop a `never_suggest` entry."""
    home = _resolve_home(args.home)
    state_dir = _resolve_state_dir(args.state_dir, home)
    machine_path = Path(args.machine) if args.machine else None
    warnings: list[str] = []
    machine = load_machine_config(
        machine_path, home=home, warnings=warnings, warn_missing=bool(args.machine)
    )
    if warnings:
        raise SetupError("\n".join(warnings))
    rules = []
    for name in args.rules or [None]:
        loaded = resolve_rules(name)
        if loaded.errors:
            raise SetupError("\n".join(loaded.errors))
        rules.extend(loaded.rules)
    roots = resolve_scan_roots(args.roots, machine)
    if not args.roots and not (machine.roots or machine.worktree_roots):
        roots = ()
    runner = Runner(timeout=machine.command_timeout_seconds)
    exclude = exclude_from_args(args, home, machine)
    ctx = ScanContext(
        roots=roots,
        rules=tuple(rules),
        machine=machine,
        runner=runner,
        inuse=InUseChecker(
            runner, home=home, roots=roots, lsof_timeout=lsof_timeout_from_args(args, machine)
        ),
        now=time.time(),
        home=home,
        state_dir=state_dir,
        env=dict(os.environ),
        machine_config_path=machine_path,
        exclude=exclude,
        deadline=time.monotonic() + getattr(args, "budget_seconds", DEFAULT_BUDGET_SECONDS),
        jobs=getattr(args, "jobs", 3),
    )
    guard = NeverGuard(
        home=home,
        state_dir=state_dir,
        owner_list=parse_exclude_lines(machine.never_suggest, home=home),
        exclude=exclude,
        protected=machine.protected,
        machine_config_path=machine_path or default_machine_config_path(home),
    )
    return ctx, guard


def build_judge(ctx: ScanContext, guard: NeverGuard, declined: frozenset[str]) -> Judge:
    """The judge with this machine's settings."""
    machine: MachineConfig = ctx.machine
    return Judge(
        ctx=ctx,
        guard=guard,
        home=ctx.home,
        declined=declined,
        handled=tuple(str(p) for p in machine.suggest_handled),
        low_gain_bytes=int(machine.suggest_low_gain_gb * GIB),
        deadline=ctx.deadline,
    )


def _inventories(ctx: ScanContext, extra: list[str], notes: list[str]) -> list[Proposal]:
    found: list[Proposal] = []
    for path in [*ctx.machine.suggest_inventories, *(Path(p) for p in extra)]:
        try:
            text = path.read_text(encoding="utf-8")
            found.extend(
                from_inventory(text, kinds=ctx.machine.suggest_inventory_kinds, now=ctx.now)
            )
        except (OSError, UnicodeDecodeError, InventoryError) as exc:
            detail = getattr(exc, "strerror", None) or exc
            notes.append(f"inventory {path.name} not used: {detail}")
    return found


def _processes(items: list[Item]) -> list[dict[str, object]]:
    rows = []
    for item in items:
        info = item.to_dict().get("process")
        if item.provider == "processes" and item.verdict == "candidate" and isinstance(info, dict):
            rows.append(
                {
                    "pid": info["pid"],
                    "bytes": int(info["rss_kb"]) * 1024,
                    "command": info["command_short"],
                }
            )
    return rows


def make_list(ctx: ScanContext, guard: NeverGuard, judge: Judge, args: argparse.Namespace) -> SuggestionList:
    """Ask every source, judge, number."""
    notes: list[str] = []
    mole_paths: list[MolePath] = []
    large: list[MolePath] = []
    if not args.no_mole:
        # Before the process list is taken: Mole reads the folders it looks at.
        mole = read_mole(
            ctx.runner,
            home=ctx.home,
            now=ctx.now,
            ask_preview=ctx.machine.mole_preview,
            analyze_file=Path(args.mole_analyze) if args.mole_analyze else None,
            preview_file=Path(args.mole_preview) if args.mole_preview else None,
        )
        mole_paths, large = mole.paths, mole.large
        notes.extend(mole.notes)
    ctx.inuse.preload()
    items = scan_all(ctx) if ctx.roots else []
    proposals = list(from_scan(items))
    if is_mac(ctx.env):
        folders = ctx.env.get("SWEEPSMITH_APP_FOLDERS")
        apps = [Path(p) for p in folders.split(":")] if folders else None
        proposals.extend(from_mac(ctx.home, ctx.now, ctx.env, apps))
    proposals.extend(_inventories(ctx, args.inventory or [], notes))
    proposals.extend(from_mole(mole_paths, ctx.home))
    lines = judge.run(proposals)
    trash = measure_trash(home=ctx.home, env=ctx.env)
    notes.extend(ctx.warnings)
    if ctx.not_scanned:
        notes.append(f"{len(ctx.not_scanned)} paths were not scanned (time limit)")
    return SuggestionList(
        made_at=ctx.now,
        lines=lines,
        left=judge.left,
        trash_bytes=trash.size_bytes if trash.known else None,
        processes=_processes(items),
        large=[
            {"path": judge.short(row.path), "bytes": row.size_bytes}
            for row in sorted(large, key=lambda r: -(r.size_bytes or 0))[:LARGE_SHOWN]
        ],
        notes=notes,
        list_id=list_id_of(lines),
    )


def run_suggest(args: argparse.Namespace) -> int:
    """Print the waiting list, or make a new one."""
    try:
        ctx, guard = build_context(args)
        store = Store(ctx.state_dir)
        declined = frozenset(store.declined())
    except (SetupError, AnswerError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    except ExcludeFileError as exc:
        return report_exclude_error(exc)
    lang = args.lang or ctx.machine.suggest_language
    found = None
    if not args.new and not args.dry_run:
        found = waiting_list(store, now=ctx.now, valid_days=ctx.machine.suggest_valid_days)
    waiting = found is not None
    if found is None:
        found = make_list(ctx, guard, build_judge(ctx, guard, declined), args)
        if not args.dry_run:
            store.save(found)
    if args.json:
        output = json.dumps(found.to_dict(), ensure_ascii=False, indent=2) + "\n"
    elif args.full:
        output = full_text(found, lang)
    else:
        output = short_text(found, lang, max_lines=args.max_lines, waiting=waiting)
    sys.stdout.write(output)
    return 0


def add_common_arguments(parser: argparse.ArgumentParser) -> None:
    """Flags shared by `suggest` and `answer`."""
    parser.add_argument("--root", action="append", dest="roots", metavar="PATH",
                        help="Folder with projects to scan (repeatable; default: roots of machine.toml).")
    parser.add_argument("--rules", action="append", metavar="FILE",
                        help="Rules file or bundled pack (repeatable; default: the default rules).")
    parser.add_argument("--machine", metavar="FILE", help="Path to machine.toml.")
    parser.add_argument("--state-dir", metavar="DIR", help="Folder of the lists and the answers.")
    parser.add_argument("--home", metavar="DIR", help="Home folder to look at.")
    parser.add_argument("--lang", choices=LANGUAGES, help="Language of the list (default: machine.toml, or en).")
    parser.add_argument("--json", action="store_true", help="Print JSON.")
    parser.add_argument("--budget-seconds", type=_positive_float, default=DEFAULT_BUDGET_SECONDS,
                        metavar="N", help="Time limit; what is not measured by then is never called safe.")
    add_exclude_argument(parser)
    add_lsof_timeout_argument(parser)


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith suggest`."""
    add_common_arguments(parser)
    parser.add_argument("--new", action="store_true",
                        help="Make a new list even when the last one still waits for an answer.")
    parser.add_argument("--dry-run", action="store_true",
                        help="Do not save the list (it cannot be answered then).")
    parser.add_argument("--full", action="store_true", help="Print every line and what was left out.")
    parser.add_argument("--max-lines", type=_positive_int, default=DEFAULT_MAX_LINES, metavar="N",
                        help=f"Longest message in lines (default {DEFAULT_MAX_LINES}).")
    parser.add_argument("--inventory", action="append", metavar="FILE",
                        help="JSON inventory of another tool (repeatable; added to machine.toml).")
    parser.add_argument("--no-mole", action="store_true", help="Do not ask Mole.")
    parser.add_argument("--mole-analyze", metavar="FILE",
                        help="Saved output of `mo analyze --json` instead of running it.")
    parser.add_argument("--mole-preview", metavar="FILE",
                        help="Saved preview list of `mo clean --dry-run` instead of running it.")
    parser.set_defaults(func=run_suggest)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_suggest"]
