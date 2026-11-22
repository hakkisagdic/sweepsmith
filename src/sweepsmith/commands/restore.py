"""`sweepsmith restore` subcommand: move a quarantined entry back to its original path."""

from __future__ import annotations

import argparse
import json
import sys

from sweepsmith.commands.scan import _resolve_home, _resolve_state_dir
from sweepsmith.quarantine import QuarantineLockError, restore_item

COMMAND_NAME = "restore"
COMMAND_HELP = (
    "Restore a quarantined entry by manifest id or original path without overwriting."
)


def run_restore(args: argparse.Namespace) -> int:
    """Execute the restore subcommand. Exit codes: 0 ok, 1 refused, 2 bad args."""
    if not isinstance(args.target, str) or not args.target.strip():
        sys.stderr.write("target must be a non-empty manifest id or path\n")
        return 2

    home = _resolve_home(args.home)
    state_dir = _resolve_state_dir(args.state_dir, home)

    try:
        result = restore_item(args.target, state_dir=state_dir)
    except QuarantineLockError as exc:
        sys.stderr.write(f"refused: {exc}\n")
        return 1

    if args.json:
        sys.stdout.write(json.dumps(result.to_dict(), indent=2) + "\n")
    elif result.ok:
        sys.stdout.write(result.message + "\n")
    else:
        sys.stderr.write(result.message + "\n")
    return 0 if result.ok else 1


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith restore`."""
    parser.add_argument(
        "target",
        metavar="MANIFEST_ID_OR_PATH",
        help="Manifest entry id (<YYYYmmdd-HHMMSS>/<n>) or original path to restore.",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory containing quarantine storage and manifest.",
    )
    parser.add_argument(
        "--home",
        metavar="DIR",
        help="Override home directory used for default state directory.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON result to stdout instead of plain text.",
    )
    parser.set_defaults(func=run_restore)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_restore"]
