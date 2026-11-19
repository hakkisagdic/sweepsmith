"""Single-pass cached open-file detection via lsof."""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
import os
from pathlib import Path
from typing import Iterable

from sweepsmith.run import Runner


@dataclass(frozen=True)
class InUseStatus:
    """Result of checking whether a path or any descendant is currently open."""

    in_use: bool
    unsure: bool
    reason: str = ""


def normalize_open_path(raw: Path | str) -> str:
    """Normalize path slashes and macOS /private/ prefix consistently with lsof output."""
    text = os.fspath(raw)
    if not text:
        return ""
    norm = os.path.normpath(text)
    if norm == "/private":
        return "/"
    if norm.startswith("/private/"):
        return norm[len("/private"):]
    return norm


def under_open(target: Path | str, open_paths: Iterable[str]) -> bool:
    """Return True if any open path equals target or lies directly beneath target/."""
    norm_target = normalize_open_path(target)
    if not norm_target:
        return False
    prefix = "/" if norm_target == "/" else norm_target + "/"
    for open_path in open_paths:
        norm_open = normalize_open_path(open_path)
        if not norm_open:
            continue
        if norm_open == norm_target or norm_open.startswith(prefix):
            return True
    return False


class InUseChecker:
    """Runs at most one `lsof -nP -F n` pass per scan and caches the open-path index."""

    def __init__(self, runner: Runner) -> None:
        self._runner = runner
        self._loaded = False
        self._unsure_reason: str = ""
        self._open_set: set[str] = set()
        self._open_sorted: list[str] = []

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        res = self._runner.run(["lsof", "-nP", "-F", "n"])
        if not res.ok:
            self._unsure_reason = res.reason or "lsof failed"
            return

        paths: set[str] = set()
        for line in res.stdout.splitlines():
            if not line.startswith("n") or len(line) <= 1:
                continue
            raw_path = line[1:]
            if not raw_path.startswith("/"):
                continue
            norm = normalize_open_path(raw_path)
            if norm:
                paths.add(norm)
        self._open_set = paths
        self._open_sorted = sorted(paths)

    def check(self, target: Path | str) -> InUseStatus:
        """Check whether target or anything underneath it is open in the cached lsof pass."""
        self._ensure_loaded()
        if self._unsure_reason:
            return InUseStatus(in_use=False, unsure=True, reason=self._unsure_reason)

        norm_target = normalize_open_path(target)
        if not norm_target:
            return InUseStatus(in_use=False, unsure=False)

        if norm_target in self._open_set:
            return InUseStatus(in_use=True, unsure=False, reason="open handle on path")

        prefix = "/" if norm_target == "/" else norm_target + "/"
        idx = bisect_left(self._open_sorted, prefix)
        if idx < len(self._open_sorted) and self._open_sorted[idx].startswith(prefix):
            return InUseStatus(in_use=True, unsure=False, reason="open handle under path")

        return InUseStatus(in_use=False, unsure=False)


__all__ = [
    "InUseChecker",
    "InUseStatus",
    "normalize_open_path",
    "under_open",
]
