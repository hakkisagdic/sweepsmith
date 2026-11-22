"""Shared contracts and data model for sweepsmith."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

DEFAULT_SCAN_JOBS = 3


class Cls(StrEnum):
    """Safety classification for discovered items."""

    REGENERABLE = "regenerable"
    AUTHORED = "authored"
    FOREIGN = "foreign"
    UNKNOWN = "unknown"


class Verdict(StrEnum):
    """Disposition decision produced by the safety engine."""

    CANDIDATE = "candidate"
    KEEP = "keep"


class ActionKind(StrEnum):
    """Supported action descriptors (execution belongs to a later slice)."""

    RMTREE = "rmtree"
    COMMAND = "command"
    QUARANTINE = "quarantine"
    REPORT = "report"


@dataclass(frozen=True)
class ActionSpec:
    """Describes the planned action for an item without performing it."""

    kind: ActionKind = ActionKind.REPORT
    argv: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        kind = ActionKind(self.kind)
        argv = tuple(self.argv)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "argv", argv)

        if kind == ActionKind.COMMAND:
            if not argv or any(not isinstance(part, str) or not part for part in argv):
                raise ValueError("command ActionSpec requires non-empty string argv")
        elif argv:
            raise ValueError(f"ActionSpec kind {kind.value!r} must have empty argv")

    def to_dict(self) -> dict[str, Any]:
        """Serialize action specification to JSON-safe dict."""
        return {
            "kind": str(self.kind),
            "argv": list(self.argv),
        }


@dataclass(frozen=True)
class Item:
    """Single scanned item produced by a provider and classified by the engine."""

    id: str
    provider: str
    kind: str
    path: str
    size_bytes: int
    age_days: float
    owner: str | None
    cls: Cls
    verdict: Verdict
    reason: str
    action: ActionSpec
    undo: str
    rule_id: str | None = field(default=None, kw_only=True)
    category: str | None = field(default=None, kw_only=True)
    tier: str | None = field(default=None, kw_only=True)
    activity_days: float | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        object.__setattr__(self, "cls", Cls(self.cls))
        object.__setattr__(self, "verdict", Verdict(self.verdict))
        if not isinstance(self.action, ActionSpec):
            raise TypeError("action must be an ActionSpec")
        if self.size_bytes < 0:
            raise ValueError("size_bytes must be non-negative")
        if self.age_days < 0:
            raise ValueError("age_days must be non-negative")
        if self.activity_days is not None and self.activity_days < 0:
            raise ValueError("activity_days must be non-negative")

    @property
    def ref(self) -> str:
        """Alias for path or object reference."""
        return self.path

    @property
    def verdict_label(self) -> str:
        """Human-readable verdict string, e.g. 'keep (unsure: lsof failed)'."""
        if self.reason:
            return f"{self.verdict} ({self.reason})"
        return str(self.verdict)

    def to_dict(self, category: str | None = None) -> dict[str, Any]:
        """Serialize item to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "provider": self.provider,
            "kind": self.kind,
            "category": category or self.category or "other",
            "path": self.path,
            "size_bytes": self.size_bytes,
            "age_days": round(self.age_days, 3),
            "activity_days": (
                round(self.activity_days, 3) if self.activity_days is not None else None
            ),
            "tier": self.tier,
            "owner": self.owner,
            "cls": str(self.cls),
            "verdict": str(self.verdict),
            "verdict_label": self.verdict_label,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "action": self.action.to_dict(),
            "undo": self.undo,
        }


def make_item_id(provider: str, kind: str, path_or_ref: str) -> str:
    """Create a deterministic short identifier for a provider/kind/path tuple."""
    digest = hashlib.sha256(f"{provider}:{kind}:{path_or_ref}".encode()).hexdigest()
    return digest[:16]


@dataclass
class ScanContext:
    """Runtime context passed to every provider during a scan."""

    roots: tuple[Path, ...]
    rules: tuple[Any, ...]
    machine: Any
    runner: Any
    inuse: Any
    now: float
    home: Path
    state_dir: Path
    env: Mapping[str, str]
    warnings: list[str] = field(default_factory=list)
    machine_config_path: Path | None = None
    deadline: float | None = None
    jobs: int = DEFAULT_SCAN_JOBS
    timings: dict[str, float] = field(default_factory=dict)
    not_scanned: list[str] = field(default_factory=list)
    exclude: Any = None
    serial: bool = False
    _worktree_hot_cache: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    _activity_cache: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    _git_ignore_cache: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)


__all__ = [
    "DEFAULT_SCAN_JOBS",
    "ActionKind",
    "ActionSpec",
    "Cls",
    "Item",
    "ScanContext",
    "Verdict",
    "make_item_id",
]
