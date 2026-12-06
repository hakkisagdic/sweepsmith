"""Dynamic pkgutil-based CLI subcommand discovery.

Each command module exposes register(parser) and may set COMMAND_NAME and COMMAND_HELP.
"""

from __future__ import annotations

import argparse
import importlib
import pkgutil
from typing import Any, Callable


def register_commands(subparsers: argparse._SubParsersAction[Any]) -> list[str]:
    """Discover and register every command module in sweepsmith.commands."""
    registered: list[str] = []
    module_infos = sorted(pkgutil.iter_modules(__path__), key=lambda info: info.name)
    for info in module_infos:
        if info.name.startswith("_"):
            continue
        mod = importlib.import_module(f"{__name__}.{info.name}")
        register_fn: Callable[[argparse.ArgumentParser], None] | None = getattr(
            mod, "register", None
        )
        if not callable(register_fn):
            continue
        cmd_name = getattr(mod, "COMMAND_NAME", info.name.replace("_", "-"))
        cmd_help = getattr(mod, "COMMAND_HELP", "")
        cmd_parser = subparsers.add_parser(cmd_name, help=cmd_help, description=cmd_help)
        register_fn(cmd_parser)
        registered.append(cmd_name)
    return registered


__all__ = ["register_commands"]
