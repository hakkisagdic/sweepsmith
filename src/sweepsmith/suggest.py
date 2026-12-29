"""Turns proposals into one numbered list a person can answer with "1, 3, 5".

Each proposal is judged the same way, whoever made it: is it something never offered, is it in
use, does it hold unfinished work, how much space does it really free, and is anything unsure.
Only what a tool rebuilds, with every check answered, is called safe. The list has an id made from
its lines, so an answer cannot land on another list.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field, replace
from functools import cached_property
from pathlib import Path, PurePath
from typing import Any

from sweepsmith.exclude import same_name_key
from sweepsmith.neversuggest import NeverGuard
from sweepsmith.proposals import Proposal
from sweepsmith.realsize import Measure, measure
from sweepsmith.wholefolder import inspect_checkout, inspect_repos_inside, inspect_whole_folder

SAFE = "safe"
ASK = "ask"
MAIN = "main"
LOW = "low"
GIB = 1024**3
DEFAULT_LOW_GAIN_GB = 1.0
MIN_SHOWN_BYTES = 1024 * 1024
LIST_VERSION = 1
_CACHE_LOOK_DEPTH = 2
# Rebuilt by package managers: their folders are full of files named "token" or "secret".
_NO_LOOK_KINDS = frozenset({"deps", "build", "test-temp", "clone", "worktree", "app", "tool"})
# Moved as whole folders that a person or an agent may have written in.
_WORK_CHECK_KINDS = frozenset(
    {"temp", "run-folder", "other", "download", "dotfile", "logs", "leftover", "backup", "model"}
)
_SOURCE_ORDER = {"scan": 0, "mac": 1, "inventory": 2, "mole": 3}


@dataclass(frozen=True)
class Member:
    """One path of a line, with what it was when the list was made."""

    path: str
    dev: int
    ino: int
    is_dir: bool


@dataclass(frozen=True)
class Line:
    """One suggestion."""

    key: str
    kind: str
    names: tuple[str, ...]
    where: str
    members: tuple[Member, ...]
    commands: tuple[str, ...]
    frees: int
    shared: int
    last_used: float | None
    risk: str
    group: str
    unsure: str = ""
    back: str = ""
    sources: tuple[str, ...] = ()
    recheck_by_scan: bool = False
    number: int = 0

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe form."""
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Line:
        """Read a line of a saved list back."""
        data = dict(raw)
        data["members"] = tuple(Member(**m) for m in raw["members"])
        for name in ("names", "commands", "sources"):
            data[name] = tuple(raw[name])
        return cls(**data)


@dataclass
class SuggestionList:
    """The whole answer of `sweepsmith suggest`."""

    made_at: float
    lines: list[Line]
    left: list[dict[str, Any]] = field(default_factory=list)
    trash_bytes: int | None = None
    processes: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    list_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe form."""
        return {
            "schema_version": LIST_VERSION,
            "list_id": self.list_id,
            "made_at": self.made_at,
            "lines": [line.to_dict() for line in self.lines],
            "left": self.left,
            "trash_bytes": self.trash_bytes,
            "processes": self.processes,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SuggestionList:
        """Read a saved list back."""
        if raw.get("schema_version") != LIST_VERSION:
            raise ValueError("unknown list version")
        found = cls(
            made_at=float(raw["made_at"]),
            lines=[Line.from_dict(line) for line in raw["lines"]],
            left=list(raw["left"]),
            trash_bytes=raw["trash_bytes"],
            processes=list(raw["processes"]),
            notes=list(raw["notes"]),
            list_id=str(raw["list_id"]),
        )
        if found.list_id != list_id_of(found.lines):
            raise ValueError("the saved list was changed")
        return found


def list_id_of(lines: Sequence[Line]) -> str:
    """Short id of what the numbers stand for (sizes and dates may change without a new id)."""
    parts = [
        [
            line.number,
            line.key,
            line.risk,
            [[m.path, m.dev, m.ino] for m in line.members],
            list(line.commands),
        ]
        for line in lines
    ]
    digest = hashlib.sha256(json.dumps(parts, ensure_ascii=False).encode("utf-8", "surrogateescape"))
    return digest.hexdigest()[:8]


@dataclass
class Judge:
    """Everything needed to decide about a proposal."""

    ctx: Any
    guard: NeverGuard
    home: Path
    declined: frozenset[str] = frozenset()
    handled: tuple[str, ...] = ()
    low_gain_bytes: int = int(DEFAULT_LOW_GAIN_GB * GIB)
    deadline: float | None = None
    clone_lookup: Any = None
    left: list[dict[str, Any]] = field(default_factory=list)

    def leave(self, what: str, reason: str) -> None:
        """Remember what is not offered, and why."""
        self.left.append({"what": what, "reason": reason, "count": 1})

    def run(self, proposals: Iterable[Proposal]) -> list[Line]:
        """Judge, merge the small ones, number the rest."""
        ordered = sorted(proposals, key=lambda p: _SOURCE_ORDER.get(p.source, 9))
        taken: list[str] = []
        seen_commands: set[str] = set()
        lines: list[Line] = []
        for proposal in ordered:
            before = len(self.left)
            line = self._judge(proposal, taken, seen_commands)
            if len(proposal.paths) > 1:
                self._one_row_per_reason(before)
            if line is not None:
                lines.append(line)
                taken.extend(os.path.realpath(member.path) for member in line.members)
                seen_commands.update(line.commands)
        lines = self._last_use_check(lines)
        return number_lines(self._merge_small(lines))

    def _one_row_per_reason(self, start: int) -> None:
        """Thousands of temp folder entries left for one reason are one row with a count."""
        rows: dict[str, dict[str, Any]] = {}
        for row in self.left[start:]:
            known = rows.setdefault(row["reason"], row)
            if known is not row:
                known["count"] += row["count"]
        self.left[start:] = rows.values()

    # -- one proposal --------------------------------------------------------------------------

    def _judge(self, p: Proposal, taken: list[str], commands: set[str]) -> Line | None:
        shown = p.paths[0] if p.paths else p.name
        if p.leave:
            self.leave(shown, p.leave)
            return None
        reason = self.guard.name_reason(p.name, p.command or "")
        if reason is not None:
            self.leave(shown, reason)
            return None
        if p.command and p.command in commands:
            return None
        # A thing with a removal command is not moved, but its folder obeys the same rules.
        members: list[Member] = []
        unsure = ""
        for path in p.paths:
            member, problem = self._member(p, os.path.normpath(path), taken)
            if member is not None:
                members.append(member)
                unsure = unsure or problem
        if p.paths and not members:
            return None
        if self._is_declined(p, members):
            return None

        kept, sizes = self._measured(p, members)
        if p.paths and not kept:
            return None
        if not sizes.complete:
            unsure = unsure or sizes.problem
        frees = sizes.frees if p.paths else max(0, p.size_bytes or 0)
        rebuilt = p.rebuilt and not p.command
        return Line(
            key=_line_key(p, kept),
            kind=p.kind,
            names=(p.name,),
            where=self.short(self._where(kept)) if kept else "",
            members=tuple(kept),
            commands=(p.command,) if p.command else (),
            frees=frees,
            shared=sizes.shared,
            last_used=sizes.last_used if sizes.last_used is not None else p.last_used,
            risk=SAFE if rebuilt and not unsure else ASK,
            group=MAIN,
            unsure=unsure,
            back=p.back,
            sources=(p.source,),
            recheck_by_scan=p.recheck_by_scan,
        )

    def _member(self, p: Proposal, path: str, taken: list[str]) -> tuple[Member | None, str]:
        reason = self.guard.reason(path)
        if reason is not None:
            self.leave(path, reason)
            return None, ""
        try:
            st = os.lstat(path)
        except OSError:
            return None, ""
        if stat.S_ISLNK(st.st_mode):
            self.leave(path, "a link")
            return None, ""
        real = os.path.realpath(path)
        for other in taken:
            if _nested(real, other):
                return None, ""
        for folder in self.handled:
            if _nested(real, os.path.realpath(folder)):
                self.leave(path, "another job cleans it")
                return None, ""
        if self._is_refused(path) or self._is_refused(real):
            self.leave(path, "refused before")
            return None, ""
        used = self.ctx.inuse.check(path, scope=path)
        if used.in_use:
            self.leave(path, "in use")
            return None, ""
        problem = used.reason if used.unsure else ""
        is_dir = stat.S_ISDIR(st.st_mode)
        if is_dir and p.kind in _WORK_CHECK_KINDS and not p.command:
            evidence = inspect_whole_folder(Path(path), self.ctx)
            if evidence.keep_reason:
                self.leave(path, evidence.keep_reason)
                return None, ""
        elif is_dir and p.source != "scan":
            # The scan has judged its own; another program's word for "rebuilt" is not enough.
            unknown = ""
            if p.kind == "worktree":
                keep = inspect_checkout(Path(path), self.ctx)
            else:
                keep, unknown = inspect_repos_inside(Path(path), self.ctx)
            if keep:
                self.leave(path, keep)
                return None, ""
            if p.source != "answer":
                # Said on the line, so who approves it has read it.
                problem = problem or unknown
        return Member(path, st.st_dev, st.st_ino, is_dir), problem

    def member_now(
        self, kind: str, path: str, command: str = "", *, scanned: bool = False
    ) -> tuple[Member | None, str]:
        """Judge one path of an approved line again (the reason for a no goes to ``left``)."""
        source = "scan" if scanned else "answer"
        return self._member(Proposal(kind, path, (path,), source, command=command), path, [])

    @cached_property
    def _refused(self) -> tuple[set[str], set[str]]:
        """Refused paths and every folder above them; a refused temp folder can name thousands."""
        named = {key[5:] for key in self.declined if key.startswith("path:/")}
        # On a Mac /var is a link: the same folder may come back spelled the other way.
        named |= {os.path.realpath(path) for path in named}
        # It also finds a folder under any case and either Unicode form of its name.
        named = {same_name_key(path) for path in named}
        return named, {above for path in named for above in _folders_above(path)}

    def _is_refused(self, path: str) -> bool:
        """Neither a refused path, nor a folder around it, nor a part of it is offered."""
        named, around = self._refused
        key = same_name_key(path)
        return key in named or key in around or any(up in named for up in _folders_above(key))

    def _measured(self, p: Proposal, members: list[Member]) -> tuple[list[Member], Measure]:
        """Measure the members together, without those that hold something never offered."""
        kept = members
        for _ in range(2):
            sizes = self.measure(p.kind, kept)
            if not sizes.hits:
                return kept, sizes
            bad = {m.path for m in kept if any(_nested(hit, m.path) for hit in sizes.hits)}
            for path in sorted(bad):
                self.leave(path, "holds keys, conversations or a kept folder")
            kept = [m for m in kept if m.path not in bad]
            if not kept:
                break
        return kept, self.measure(p.kind, kept) if kept else Measure()

    def measure(self, kind: str, members: Sequence[Member]) -> Measure:
        """Real size of the members, looking inside as far as the kind asks for."""
        look = look_for(kind, members, self.guard)
        extra = {} if self.clone_lookup is None else {"clone_lookup": self.clone_lookup}
        return measure([m.path for m in members], deadline=self.deadline, look=look, **extra)

    def _last_use_check(self, lines: list[Line]) -> list[Line]:
        """Look at a new process list: measuring can take long enough for work to start."""
        refresh = getattr(self.ctx.inuse, "refreshed", None)
        checker = refresh() if callable(refresh) else self.ctx.inuse
        result = []
        for line in lines:
            states = [(m, checker.check(m.path, scope=m.path)) for m in line.members]
            unknown = next((state.reason for _, state in states if state.unsure), "")
            if unknown and not line.unsure:
                line = replace(line, unsure=unknown, risk=ASK)
            idle = tuple(m for m, state in states if not state.in_use)
            if len(idle) == len(states):
                result.append(line)
                continue
            for member, state in states:
                if state.in_use:
                    self.leave(member.path, "in use")
            if idle and not line.commands:
                sizes = self.measure(line.kind, idle)
                if sizes.hits:
                    continue
                result.append(replace(line, members=idle, frees=sizes.frees, shared=sizes.shared))
        return result

    def _is_declined(self, p: Proposal, members: Sequence[Member]) -> bool:
        if _line_key(p, members) in self.declined or f"merge:{p.merge}" in self.declined:
            return True
        return False

    def _merge_small(self, lines: list[Line]) -> list[Line]:
        """Lines under the low-gain limit become one line per kind and risk, in their own group."""
        big: list[Line] = []
        small: dict[tuple[str, str, bool], list[Line]] = {}
        for line in lines:
            if line.frees >= self.low_gain_bytes:
                big.append(line)
            else:
                small.setdefault((line.kind, line.risk, bool(line.commands)), []).append(line)
        for (kind, risk, by_command), group in small.items():
            if len(group) == 1:
                big.append(replace(group[0], group=LOW))
                continue
            key = f"small:{kind}:{risk}:{'command' if by_command else 'move'}"
            if key in self.declined:
                continue
            group.sort(key=lambda line: -line.frees)
            used = [line.last_used for line in group if line.last_used is not None]
            big.append(
                Line(
                    key=key,
                    kind=kind,
                    names=tuple(name for line in group for name in line.names),
                    where=self.short(self._where([m for line in group for m in line.members])),
                    members=tuple(m for line in group for m in line.members),
                    commands=tuple(c for line in group for c in line.commands),
                    frees=sum(line.frees for line in group),
                    shared=sum(line.shared for line in group),
                    last_used=max(used) if used else None,
                    risk=risk,
                    group=LOW,
                    unsure=next((line.unsure for line in group if line.unsure), ""),
                    sources=tuple(sorted({s for line in group for s in line.sources})),
                    recheck_by_scan=any(line.recheck_by_scan for line in group),
                )
            )
        # A line of nothing (an empty folder) helps nobody.
        return [
            line for line in big if line.frees + line.shared >= MIN_SHOWN_BYTES or line.commands
        ]

    @staticmethod
    def _where(members: Sequence[Member]) -> str:
        if not members:
            return ""
        if len(members) == 1:
            return members[0].path
        return os.path.commonpath([os.path.dirname(m.path) for m in members])

    def short(self, path: str) -> str:
        """The path with `~` for the home folder."""
        home = os.path.normpath(str(self.home))
        return "~" + path[len(home) :] if path == home or path.startswith(home + "/") else path


def look_for(kind: str, members: Sequence[Member], guard: NeverGuard) -> Any:
    """The question `measure` asks about each entry inside, or None when nothing is asked."""
    if kind in _NO_LOOK_KINDS:
        return None
    if kind != "cache":
        return guard.look_inside
    tops = {m.path for m in members}

    def near_the_top(folder: str, name: str, is_dir: bool) -> bool:
        # Deeper down a cache holds other people's packages, whose file names mean nothing.
        current = folder
        for _ in range(_CACHE_LOOK_DEPTH):
            if current in tops:
                return guard.look_inside(folder, name, is_dir)
            current = os.path.dirname(current)
        return False

    return near_the_top


def _folders_above(path: str) -> list[str]:
    return [str(folder) for folder in PurePath(path).parents]


def _nested(one: str, other: str) -> bool:
    """True when one path is the other or lies above or below it, however they are spelled."""
    one, other = same_name_key(one), same_name_key(other)
    return (
        one == other
        or one.startswith(other.rstrip("/") + "/")
        or other.startswith(one.rstrip("/") + "/")
    )


def _line_key(p: Proposal, members: Sequence[Member]) -> str:
    if len(p.paths) > 1:
        return f"merge:{p.merge or p.kind}"
    if members:
        return f"path:{members[0].path}"
    return f"{p.kind}:{p.name}"


def number_lines(lines: Iterable[Line]) -> list[Line]:
    """Biggest gain first, the low-gain group after it, numbered from 1."""
    ordered = sorted(lines, key=lambda line: (line.group != MAIN, -line.frees, line.key))
    return [replace(line, number=idx) for idx, line in enumerate(ordered, 1)]


def left_counts(left: Iterable[dict[str, Any]]) -> Counter[str]:
    """How many things were not offered, by reason."""
    counts: Counter[str] = Counter()
    for row in left:
        counts[str(row["reason"])] += int(row["count"])
    return counts


__all__ = [
    "ASK",
    "DEFAULT_LOW_GAIN_GB",
    "GIB",
    "LOW",
    "MAIN",
    "SAFE",
    "Judge",
    "Line",
    "Member",
    "SuggestionList",
    "left_counts",
    "list_id_of",
    "look_for",
    "number_lines",
]
