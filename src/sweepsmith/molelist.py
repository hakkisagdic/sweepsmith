"""Reads what the cleaner Mole (`mo`, https://github.com/tw93/mole) proposes; never lets it act.

Mole is a separate program under GPL-3.0. Nothing of it is copied here: the tool is asked for its
version, for `mo analyze --json` and, only when the machine file allows it, for the preview
`mo clean --dry-run`. `run.py` refuses every other command line, because Mole's `clean`, `purge`
and `installer` delete for good. Everything Mole says is a claim: each path is measured and judged
here like any other.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MIN_VERSION = (1, 25)
PREVIEW_FILE = Path(".config") / "mole" / "clean-list.txt"
PREVIEW_MAX_AGE_DAYS = 8.0
ANALYZE_TIMEOUT_SECONDS = 600.0
PREVIEW_TIMEOUT_SECONDS = 900.0

_SIZE_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(B|KB|MB|GB|TB|K|M|G|T)\b", re.IGNORECASE)
_SECTION_RE = re.compile(r"^=+\s*(.+?)\s*=+$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_UNITS = {"B": 1, "K": 1000, "M": 1000**2, "G": 1000**3, "T": 1000**4}


@dataclass(frozen=True)
class MolePath:
    """One path Mole would clean (or shows as large)."""

    path: str
    section: str = ""
    size_bytes: int | None = None
    cleanable: bool = True


@dataclass
class MoleResult:
    """What could be read from Mole, with the reasons for what could not."""

    paths: list[MolePath] = field(default_factory=list)
    large: list[MolePath] = field(default_factory=list)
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


def _entry_size(entry: dict[str, Any]) -> int | None:
    for key in ("size", "size_bytes", "bytes"):
        value = entry.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            return int(value)
        if isinstance(value, str):
            return parse_size(value)
    return None


def parse_analyze(text: str, *, home: Path) -> tuple[list[MolePath], list[MolePath], list[str]]:
    """(cleanable, other large paths, notes) from `mo analyze --json`."""
    try:
        data = json.loads(text)
    except ValueError:
        return [], [], ["mole: analyze did not print JSON"]
    if not isinstance(data, dict):
        return [], [], ["mole: analyze printed an unknown shape"]
    notes: list[str] = []
    status = data.get("scan_status")
    if isinstance(status, str) and status != "complete":
        notes.append(f"mole: analyze is {status}, so its list may be short")
    cleanable: list[MolePath] = []
    large: list[MolePath] = []
    lists = [data.get(key) for key in ("entries", "large_files", "items", "insights")]
    if not any(isinstance(entries, list) for entries in lists):
        return [], [], [*notes, "mole: analyze printed an unknown shape"]
    for entries in lists:
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                continue
            path = _clean_path(entry["path"], home)
            if path is None or path.endswith("/*"):
                continue
            mark = entry.get("cleanable") is True
            row = MolePath(path, str(entry.get("name") or ""), _entry_size(entry), mark)
            (cleanable if mark else large).append(row)
    return cleanable, large, notes


def _version(text: str) -> tuple[int, ...] | None:
    found = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    return tuple(int(part) for part in found.groups(default="0")) if found else None


def read_mole(
    runner: Any,
    *,
    home: Path,
    now: float,
    ask_preview: bool,
    analyze_file: Path | None = None,
    preview_file: Path | None = None,
) -> MoleResult:
    """Collect Mole's proposals. Files given by the caller win over running the program."""
    result = MoleResult()
    installed = False
    if analyze_file is None or preview_file is None:
        version_run = runner.run(["mo", "--version"], timeout=30.0)
        version = _version(version_run.stdout) if version_run.ok else None
        installed = version is not None and version >= MIN_VERSION
        if not version_run.ok:
            result.notes.append("mole: not installed, going on without it")
        elif not installed:
            result.notes.append("mole: version is unknown or older than 1.25, not used")

    text: str | None = None
    if analyze_file is not None:
        text = _read(analyze_file, result)
    elif installed:
        run = runner.run(["mo", "analyze", "--json"], timeout=ANALYZE_TIMEOUT_SECONDS)
        text = run.stdout if run.ok else None
        if not run.ok:
            result.notes.append(f"mole: analyze gave no answer ({run.reason})")
    if text is not None:
        cleanable, large, notes = parse_analyze(text, home=home)
        result.paths.extend(cleanable)
        result.large.extend(large)
        result.notes.extend(notes)

    preview = preview_file
    if preview is None and installed:
        default = home / PREVIEW_FILE
        if ask_preview:
            run = runner.run(["mo", "clean", "--dry-run"], timeout=PREVIEW_TIMEOUT_SECONDS)
            if not run.ok:
                result.notes.append(f"mole: the preview gave no answer ({run.reason})")
        try:
            age_days = (now - os.lstat(default).st_mtime) / 86400.0
        except OSError:
            result.notes.append("mole: no preview list")
        else:
            if age_days <= PREVIEW_MAX_AGE_DAYS:
                preview = default
            else:
                result.notes.append("mole: the preview list is too old, not used")
    if preview is not None:
        listing = _read(preview, result)
        if listing is not None:
            known = {row.path for row in result.paths}
            rows = [row for row in parse_preview(listing, home=home) if row.path not in known]
            if not rows and not known:
                result.notes.append("mole: no path could be read from the preview list")
            result.paths.extend(rows)
    return result


def _read(path: Path, result: MoleResult) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.notes.append(f"mole: cannot read {path.name}: {exc.strerror or exc}")
        return None


__all__ = ["MolePath", "MoleResult", "parse_analyze", "parse_preview", "parse_size", "read_mole"]
