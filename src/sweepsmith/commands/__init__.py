"""Dynamic pkgutil-based CLI subcommand discovery."""

from __future__ import annotations

import argparse
import importlib
import pkgutil
from typing import Any, Callable, Protocol, runtime_checkable


@runtime_checkable
class CommandModule(Protocol):
    """Interface exposed by each module under sweepsmith.commands."""

    COMMAND_NAME: str
    COMMAND_HELP: str

    def register(self, parser: argparse.ArgumentParser) -> None:
        """Configure arguments and default handler on parser."""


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


__all__ = ["CommandModule", "register_commands"]
