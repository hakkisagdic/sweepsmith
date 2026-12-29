"""Reads what the cleaner Mole (`mo`, https://github.com/tw93/mole) proposes; never lets it act.

Mole is a separate program under GPL-3.0. Nothing of it is copied here: its preview list is read
and, only when the machine file allows it, `mo clean --dry-run` is asked for a new one. `run.py`
refuses every other command line, also those that only sound harmless: in version 1.25.0
`mo clean --help` starts to clean, and `purge`, `installer` and `analyze` do not know `--dry-run`
or `--json`. Everything Mole says is a claim: each path is measured and judged here like any other.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PREVIEW_FILE = Path(".config") / "mole" / "clean-list.txt"
PREVIEW_MAX_AGE_DAYS = 8.0
PREVIEW_TIMEOUT_SECONDS = 900.0

_SIZE_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(B|KB|MB|GB|TB|K|M|G|T)\b", re.IGNORECASE)
_SECTION_RE = re.compile(r"^=+\s*(.+?)\s*=+$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_UNITS = {"B": 1, "K": 1000, "M": 1000**2, "G": 1000**3, "T": 1000**4}


@dataclass(frozen=True)
class MolePath:
    """One path Mole would clean."""

    path: str
    section: str = ""
    size_bytes: int | None = None


@dataclass
class MoleResult:
    """What could be read from Mole, with the reasons for what could not."""

    paths: list[MolePath] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def parse_size(text: str) -> int | None:
    """'1.2GB' -> bytes; None when there is no size."""
    found = _SIZE_RE.search(text)
    if found is None:
        return None
    number = float(found.group(1).replace(",", "."))
    return int(number * _UNITS[found.group(2)[0].upper()])


def _clean_path(raw: str, home: Path) -> str | None:
    text = raw.strip().strip("'\"")
    if text == "~" or text.startswith("~/"):
        text = str(home) + text[1:]
    if not text.startswith("/") or "\x00" in text or "/../" in text + "/":
        return None
    trimmed = text[:-2] if text.endswith("/*") else text
    return trimmed.rstrip("/") + ("/*" if text.endswith("/*") else "") or None


def parse_preview(text: str, *, home: Path) -> list[MolePath]:
    """Paths of a preview list (`clean-list.txt`, or the lines a dry run prints).

    A line is a path, optionally followed by `# size`. Headings between `===` name the section;
    lines that start with `#` and lines without a path are comments.
    """
    section = ""
    found: dict[str, MolePath] = {}
    for raw in text.splitlines():
        line = _ANSI_RE.sub("", raw).strip()
        if not line:
            continue
        heading = _SECTION_RE.match(line)
        if heading:
            section = heading.group(1)
            continue
        if line.startswith("#"):
            continue
        head, _, tail = line.partition("  #")
        if not tail:
            head, _, tail = line.partition("\t")
        path = _clean_path(head, home)
        if path is None:
            continue
        found.setdefault(path, MolePath(path, section, parse_size(tail) if tail else None))
    return list(found.values())


def read_mole(
    runner: Any,
    *,
    home: Path,
    now: float,
    ask_preview: bool,
    preview_file: Path | None = None,
) -> MoleResult:
    """Collect Mole's proposals. A file given by the caller wins over running the program."""
    result = MoleResult()
    preview = preview_file
    if preview is None:
        if ask_preview:
            run = runner.run(["mo", "clean", "--dry-run"], timeout=PREVIEW_TIMEOUT_SECONDS)
            if not run.ok:
                result.notes.append(f"mole: the preview gave no answer ({run.reason})")
        preview = home / PREVIEW_FILE
        try:
            age_days = (now - os.lstat(preview).st_mtime) / 86400.0
        except OSError:
            result.notes.append("mole: no preview list, going on without it")
            return result
        if age_days > PREVIEW_MAX_AGE_DAYS:
            result.notes.append("mole: the preview list is too old, not used")
            return result
    listing = _read(preview, result)
    if listing is not None:
        result.paths.extend(parse_preview(listing, home=home))
        if not result.paths:
            result.notes.append("mole: no path could be read from the preview list")
    return result


def _read(path: Path, result: MoleResult) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.notes.append(f"mole: cannot read {path.name}: {exc.strerror or exc}")
        return None


__all__ = ["MolePath", "MoleResult", "parse_preview", "parse_size", "read_mole"]
