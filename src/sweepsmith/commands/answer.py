"""`sweepsmith answer`: act on the numbers a person picked from the last suggestion list."""

from __future__ import annotations

import argparse
import json
import sys

from sweepsmith.answers import (
    AnswerError,
    LineResult,
    Store,
    list_for_answer,
    move,
    parse_picks,
    recheck,
    scanned_paths,
    trash_command,
)
from sweepsmith.commands.suggest import (
    SetupError,
    add_common_arguments,
    build_context,
    build_judge,
)
from sweepsmith.engine import scan_all
from sweepsmith.exclude import ExcludeFileError, report_exclude_error
from sweepsmith.messages import result_text
from sweepsmith.quarantine import QuarantineLockError, quarantine_lock

COMMAND_NAME = "answer"
COMMAND_HELP = (
    "Move the approved lines of the last suggestion list to the Trash and remember the refused "
    "ones (a trial run by default; --yes acts)."
)


def run_answer(args: argparse.Namespace) -> int:
    """Check the answer against the list, judge each path again, then move."""
    try:
        ctx, guard = build_context(args)
    except SetupError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    except ExcludeFileError as exc:
        return report_exclude_error(exc)
    store = Store(ctx.state_dir)
    lang = args.lang or ctx.machine.suggest_language
    try:
        if args.allow_again:
            count = store.allow_again(args.allow_again, now=ctx.now)
            sys.stdout.write(f"{count}\n")
            return 0 if count else 1
        with quarantine_lock(ctx.state_dir):
            return _answer(args, ctx, guard, store, lang)
    except (AnswerError, QuarantineLockError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1


def _answer(args, ctx, guard, store: Store, lang: str) -> int:  # type: ignore[no-untyped-def]
    if not args.list_id:
        raise AnswerError("name the list the answer is for")
    found = list_for_answer(
        store, args.list_id, now=ctx.now, valid_days=ctx.machine.suggest_valid_days
    )
    by_number = {line.number: line for line in found.lines}
    approved = parse_picks(args.approve or "", by_number)
    refused = parse_picks(args.decline or "", by_number)
    both = sorted(set(approved) & set(refused))
    if both:
        raise AnswerError(f"line {both[0]} is both approved and refused")
    if not approved and not refused:
        raise AnswerError("the answer names no line")

    lines = [by_number[number] for number in approved]
    command = trash_command(ctx.machine.trash_cmd) if any(x.members and not x.commands for x in lines) else ()
    ctx.inuse.preload()
    scanned = scanned_paths(scan_all(ctx)) if any(x.recheck_by_scan for x in lines) else None
    judge = build_judge(ctx, guard, frozenset())
    results: list[LineResult] = []
    for line in lines:
        result = recheck(line, judge, made_at=found.made_at, scanned=scanned)
        if args.yes:
            if result.moved:
                move(result, command)
                result.frees = result.frees if result.moved else 0
            store.record(
                {"at": ctx.now, "list_id": found.list_id, "answer": "yes", **result.to_dict()}
            )
        results.append(result)
    declined = [by_number[number] for number in refused]
    if args.yes and declined:
        store.decline(declined, now=ctx.now)
        for line in declined:
            store.record(
                {
                    "at": ctx.now,
                    "list_id": found.list_id,
                    "answer": "no",
                    "number": line.number,
                    "names": list(line.names),
                }
            )
    if args.json:
        payload = {
            "list_id": found.list_id,
            "dry_run": not args.yes,
            "results": [r.to_dict() for r in results],
            "declined": [line.number for line in declined],
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(result_text(results, lines, declined, lang, dry=not args.yes))
    return 4 if any(result.skipped for result in results) else 0


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith answer`."""
    parser.add_argument("list_id", nargs="?", help="Id of the list, as printed at its top.")
    parser.add_argument("--approve", metavar="NUMBERS", help='Lines that may go, like "1, 3, 5".')
    parser.add_argument("--decline", metavar="NUMBERS", help="Lines never to suggest again.")
    parser.add_argument("--allow-again", metavar="NAME", help="Forget a refusal (its name or path).")
    parser.add_argument("--yes", action="store_true", help="Act (without it nothing changes).")
    add_common_arguments(parser)
    parser.set_defaults(func=run_answer)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_answer"]
