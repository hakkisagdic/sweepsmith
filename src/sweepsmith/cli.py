"""Top-level CLI entrypoint for sweepsmith."""

from __future__ import annotations

import argparse
from typing import Sequence

from sweepsmith import __version__
from sweepsmith.commands import register_commands


def build_parser() -> argparse.ArgumentParser:
    """Create the root sweepsmith argument parser with discovered subcommands."""
    parser = argparse.ArgumentParser(
        prog="sweepsmith",
        description="Policy-driven read-only workspace and disk hygiene scanner.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    register_commands(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and run the selected subcommand."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handler = getattr(args, "func", None)
    if not callable(handler):
        parser.print_help()
        return 2
    return int(handler(args))


__all__ = ["build_parser", "main"]
