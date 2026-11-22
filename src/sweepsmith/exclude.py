"""User-supplied exclude list (``--exclude-file``).

One entry per line; blank lines and ``#`` comments are ignored.

* An entry without a ``/`` is a name: it matches any path segment with that name.
* An entry that contains ``/`` (or starts with ``~``) is a path: it matches that
  path and everything under it. ``~`` expands to the home directory.
* A trailing ``*`` turns the entry into a prefix: a name prefix matches any
  segment that starts with it, a path prefix matches any path that starts with it.

Excluded paths are reported as ``keep (excluded ...)``, never as candidates,
and the scanner neither descends into nor sizes them.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

EXCLUDED_REASON = "excluded by --exclude-file"


class ExcludeFileError(ValueError):
    """Raised when the exclude file cannot be read."""


def _norm(path: Path | str) -> str:
    return os.path.normpath(os.fspath(path))


@dataclass(frozen=True)
class ExcludeList:
    """Compiled exclude entries."""

    names: tuple[str, ...] = ()
    name_prefixes: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    path_prefixes: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.names or self.name_prefixes or self.paths or self.path_prefixes)

    def matches(self, path: Path | str) -> bool:
        """Return True if path (or one of its ancestors) is excluded."""
        norm = _norm(path)
        for ex in self.paths:
            if norm == ex or norm.startswith(ex.rstrip("/") + "/"):
                return True
        for pre in self.path_prefixes:
            if norm.startswith(pre):
                return True
        if self.names or self.name_prefixes:
            for seg in norm.split("/"):
                if not seg:
                    continue
                if seg in self.names:
                    return True
                if any(seg.startswith(p) for p in self.name_prefixes):
                    return True
        return False


def parse_exclude_lines(lines: Iterable[str], *, home: Path) -> ExcludeList:
    """Parse exclude entries from text lines."""
    names: list[str] = []
    name_prefixes: list[str] = []
    paths: list[str] = []
    path_prefixes: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        prefix = line.endswith("*")
        if prefix:
            line = line[:-1]
            if not line:
                continue
        if line == "~" or line.startswith("~/"):
            line = str(home) + line[1:]
        if "/" in line:
            if prefix:
                path_prefixes.append(os.path.normpath(line) if not line.endswith("/") else line)
            else:
                paths.append(_norm(line))
        elif prefix:
            name_prefixes.append(line)
        else:
            names.append(line)
    return ExcludeList(
        names=tuple(names),
        name_prefixes=tuple(name_prefixes),
        paths=tuple(paths),
        path_prefixes=tuple(path_prefixes),
    )


def load_exclude_file(path: Path | str, *, home: Path) -> ExcludeList:
    """Load an exclude file; a missing or unreadable file is an error, never silent."""
    raw = os.fspath(path)
    if raw == "~" or raw.startswith("~/"):
        raw = str(home) + raw[1:]
    try:
        text = Path(raw).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ExcludeFileError(
            f"cannot read exclude file {raw}: {type(exc).__name__}"
        ) from exc
    return parse_exclude_lines(text.splitlines(), home=home)


def add_exclude_argument(parser: argparse.ArgumentParser) -> None:
    """Register ``--exclude-file`` on a subcommand parser."""
    parser.add_argument(
        "--exclude-file",
        metavar="PATH",
        default=None,
        help=(
            "File with one name or path prefix per line ('#' comments; trailing '*' "
            "= prefix). Matching folders are reported as excluded, never descended "
            "or sized, and are never candidates."
        ),
    )


def exclude_from_args(
    args: argparse.Namespace,
    home: Path,
    machine: object | None = None,
) -> ExcludeList | None:
    """Load the exclude list named on the command line, else the machine default.

    The flag overrides the ``exclude_file`` key of machine.toml. Raises
    ExcludeFileError when the chosen file cannot be read (never silent).
    """
    path = getattr(args, "exclude_file", None)
    if not path and machine is not None:
        configured = getattr(machine, "exclude_file", None)
        if configured:
            path = os.fspath(configured)
    if not path:
        return None
    return load_exclude_file(path, home=home)


def report_exclude_error(exc: ExcludeFileError) -> int:
    """Print the error and return the usage exit code."""
    sys.stderr.write(f"{exc}\n")
    return 2


__all__ = [
    "EXCLUDED_REASON",
    "ExcludeFileError",
    "ExcludeList",
    "add_exclude_argument",
    "exclude_from_args",
    "load_exclude_file",
    "parse_exclude_lines",
    "report_exclude_error",
]
