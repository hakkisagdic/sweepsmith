"""Carries out the answer to a suggestion list: moves what was approved, remembers what was not.

An answer names a list by its id. Only the list made last takes answers, for a limited time, and
every path is judged again right before it moves: the same file as in the list, still not in use,
still nothing inside that is never offered, nothing written since. Moving is the job of the
program named in `trash_cmd`, so everything can be put back; nothing here moves or deletes.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sweepsmith.model import Verdict
from sweepsmith.run import DisallowedCommandError, is_allowed_mover, run_mover
from sweepsmith.statefiles import make_private_dir, open_private
from sweepsmith.suggest import Judge, Line, Member, SuggestionList

DEFAULT_VALID_DAYS = 7.0
MOVE_BATCH = 50
MOVE_TIMEOUT_SECONDS = 1800.0
# Written to while they wait for an answer; their content is rebuilt anyway.
_MAY_CHANGE_KINDS = frozenset({"cache", "clone"})

_PICK_SPLIT_RE = re.compile(r"\s*(?:[,;\s]|\bve\b|\band\b)\s*")
_PICK_RE = re.compile(r"^(\d{1,4})(?:-(\d{1,4}))?$")


class AnswerError(ValueError):
    """Raised when an answer cannot be used; nothing was moved."""


def parse_picks(text: str, numbers: Iterable[int]) -> list[int]:
    """'1, 3, 5-6' -> [1, 3, 5, 6]. Anything that is not a number of the list is an error."""
    known = set(numbers)
    picked: list[int] = []
    for part in _PICK_SPLIT_RE.split(text.strip().rstrip(".")):
        if not part:
            continue
        found = _PICK_RE.match(part)
        if found is None:
            raise AnswerError(f"not a number: {part!r}")
        first = int(found.group(1))
        last = int(found.group(2) or first)
        if last < first:
            raise AnswerError(f"not a range: {part!r}")
        for number in range(first, last + 1):
            if number not in known:
                raise AnswerError(f"the list has no line {number}")
            if number not in picked:
                picked.append(number)
    return picked


class Store:
    """The files of the suggestions under the state folder."""

    def __init__(self, state_dir: Path) -> None:
        self.folder = state_dir / "suggestions"
        self.current = self.folder / "current.json"
        self.declined_file = self.folder / "declined.jsonl"
        self.log = self.folder / "answers.jsonl"

    def _append(self, path: Path, rows: Iterable[dict[str, Any]]) -> None:
        make_private_dir(self.folder)
        with open_private(path, "a") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def save(self, found: SuggestionList) -> None:
        """Make this the list that takes answers."""
        make_private_dir(self.folder)
        with open_private(self.current, "w") as fh:
            json.dump(found.to_dict(), fh, ensure_ascii=False, indent=1)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())

    def load(self) -> SuggestionList | None:
        """The list made last, or None when there is none or it cannot be trusted."""
        try:
            raw = json.loads(self.current.read_text(encoding="utf-8"))
            return SuggestionList.from_dict(raw)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None

    def declined(self) -> dict[str, str]:
        """Refused lines: key -> name. An unreadable file is an error: a refusal is never forgotten."""
        try:
            rows = self.declined_file.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return {}
        except (OSError, UnicodeDecodeError) as exc:
            raise AnswerError(f"cannot read {self.declined_file}: {exc}") from exc
        known: dict[str, str] = {}
        for number, raw in enumerate(rows, 1):
            try:
                row = json.loads(raw)
                key, name, again = str(row["key"]), str(row["name"]), bool(row.get("again"))
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise AnswerError(f"cannot read line {number} of {self.declined_file}") from exc
            if again:
                known.pop(key, None)
            else:
                known[key] = name
        return known

    def decline(self, lines: Iterable[Line], *, now: float) -> None:
        """Remember refused lines with every path in them, and each name of a combined line."""
        rows = []
        for line in lines:
            name = line.names[0] if line.names else line.where
            # Another source may bring one folder of the line back alone, so its paths count too.
            keys = [line.key, *(f"path:{member.path}" for member in line.members)]
            if line.key.startswith("small:"):
                keys += [f"{line.kind}:{one}" for one in line.names]
            rows += [{"key": key, "name": name, "at": now} for key in dict.fromkeys(keys)]
        self._append(self.declined_file, rows)

    def allow_again(self, name: str, *, now: float) -> int:
        """Forget refusals whose key, name or path is ``name``; returns how many."""
        keys = [
            key
            for key, known in self.declined().items()
            if name in (key, known, key.partition(":")[2])
        ]
        rows = [{"key": key, "name": name, "at": now, "again": True} for key in keys]
        if rows:
            self._append(self.declined_file, rows)
        return len(keys)

    def record(self, row: dict[str, Any]) -> None:
        """Append one line to the log of answers."""
        self._append(self.log, [row])

    def answered(self, list_id: str) -> bool:
        """True when some line of this list was answered already."""
        try:
            text = self.log.read_text(encoding="utf-8")
        except OSError:
            return False
        for raw in text.splitlines():
            try:
                if json.loads(raw).get("list_id") == list_id:
                    return True
            except (ValueError, AttributeError):
                continue
        return False


def waiting_list(store: Store, *, now: float, valid_days: float) -> SuggestionList | None:
    """The list that still waits for an answer, so a nightly run does not change its numbers."""
    found = store.load()
    if found is None or not found.lines or not 0 <= now - found.made_at <= valid_days * 86400.0:
        return None
    return None if store.answered(found.list_id) else found


def list_for_answer(
    store: Store, list_id: str, *, now: float, valid_days: float
) -> SuggestionList:
    """The saved list an answer belongs to, or an AnswerError."""
    found = store.load()
    if found is None:
        raise AnswerError("there is no list to answer")
    if found.list_id != list_id.strip().casefold():
        raise AnswerError(
            f"the answer is for list {list_id}, but the list is now {found.list_id}; ask again"
        )
    if not 0 <= now - found.made_at <= valid_days * 86400.0:
        raise AnswerError(f"list {found.list_id} is older than {valid_days:g} days; ask again")
    return found


@dataclass
class LineResult:
    """What happened to one approved line."""

    number: int
    names: tuple[str, ...]
    moved: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    commands: tuple[str, ...] = ()
    frees: int = 0

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe form."""
        return {
            "number": self.number,
            "names": list(self.names),
            "moved": self.moved,
            "skipped": [{"path": p, "reason": r} for p, r in self.skipped],
            "commands": list(self.commands),
            "frees": self.frees,
        }


def trash_command(configured: Sequence[str]) -> tuple[str, ...]:
    """The program that moves things to the Trash, or an AnswerError."""
    if configured:
        if not is_allowed_mover(configured):
            raise AnswerError(f"trash_cmd is not allowed: {list(configured)!r}")
        return tuple(configured)
    raise AnswerError("no trash command: set trash_cmd in machine.toml")


def recheck(line: Line, judge: Judge, *, made_at: float, scanned: set[str] | None) -> LineResult:
    """Judge an approved line again; ``moved`` holds what may move now."""
    result = LineResult(line.number, line.names)
    if line.commands:
        # Such a command deletes for good, so it is named only while its thing is as it was. Each
        # comes with one path or none; when some have none, one no holds them all back.
        reasons = [
            _why_not_now(member, line, judge, made_at, None, command=line.commands[0])
            for member in line.members
        ]
        result.skipped = [
            (member.path, why) for member, why in zip(line.members, reasons, strict=True) if why
        ]
        if not result.skipped:
            result.commands = line.commands
        elif len(line.members) == len(line.commands):
            result.commands = tuple(
                one for one, why in zip(line.commands, reasons, strict=True) if why is None
            )
        return result
    good: list[Member] = []
    for member in line.members:
        reason = _why_not_now(member, line, judge, made_at, scanned)
        if reason is None:
            good.append(member)
        else:
            result.skipped.append((member.path, reason))
    result.moved = [member.path for member in good]
    if good:
        result.frees = judge.measure(line.kind, good).frees
    return result


def _why_not_now(
    member: Member,
    line: Line,
    judge: Judge,
    made_at: float,
    scanned: set[str] | None,
    command: str = "",
) -> str | None:
    try:
        st = os.lstat(member.path)
    except OSError:
        return "already gone"
    same = (st.st_dev, st.st_ino, stat.S_ISDIR(st.st_mode)) == (
        member.dev,
        member.ino,
        member.is_dir,
    )
    if not same or stat.S_ISLNK(st.st_mode):
        return "something else is there now"
    by_scan = scanned is not None and line.recheck_by_scan
    if by_scan and member.path not in scanned:
        return "the scan no longer lists it"
    before = len(judge.left)
    found, problem = judge.member_now(line.kind, member.path, command, scanned=by_scan)
    if found is None:
        return str(judge.left[-1]["reason"]) if len(judge.left) > before else "already gone"
    if problem:
        return f"unsure: {problem}"
    sizes = judge.measure(line.kind, [member])
    if sizes.hits:
        return "holds keys, conversations or a kept folder"
    if line.kind not in _MAY_CHANGE_KINDS:
        if not sizes.complete:
            return f"unsure: {sizes.problem}"
        if sizes.newest_change is not None and sizes.newest_change > made_at:
            return "changed after the list was made"
    return None


def scanned_paths(items: Iterable[Any]) -> set[str]:
    """Paths the scan calls candidates right now."""
    return {item.path for item in items if item.verdict is Verdict.CANDIDATE}


def move(
    result: LineResult, command: Sequence[str], *, env: Mapping[str, str] | None = None
) -> None:
    """Move the approved paths; what is still there afterwards counts as not moved."""
    wanted = result.moved
    result.moved = []
    for start in range(0, len(wanted), MOVE_BATCH):
        batch = wanted[start : start + MOVE_BATCH]
        try:
            run = run_mover(command, batch, timeout=MOVE_TIMEOUT_SECONDS, env=env)
            problem = "" if run.ok else (run.stderr.strip().splitlines() or [run.reason])[-1]
        except DisallowedCommandError as exc:
            problem = str(exc)
        for path in batch:
            if os.path.lexists(path):
                result.skipped.append((path, f"not moved: {problem or 'it is still there'}"))
            else:
                result.moved.append(path)


__all__ = [
    "DEFAULT_VALID_DAYS",
    "AnswerError",
    "LineResult",
    "Store",
    "list_for_answer",
    "move",
    "parse_picks",
    "recheck",
    "scanned_paths",
    "trash_command",
    "waiting_list",
]
