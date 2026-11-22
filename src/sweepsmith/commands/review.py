"""Read-only `sweepsmith review` subcommand for untracked, non-ignored git entries."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from sweepsmith.config import load_machine_config
from sweepsmith.engine import can_descend, is_protected, resolve_scan_roots
from sweepsmith.gitstate import measure_dir_bytes
from sweepsmith.report import SCHEMA_VERSION, format_bytes
from sweepsmith.run import Runner

COMMAND_NAME = "review"
COMMAND_HELP = (
    "List untracked, non-ignored files in git repositories as junk or work "
    "(read-only; no changes are made)."
)

DEFAULT_REVIEW_SKIP: tuple[str, ...] = (".claude", ".kiro", ".polyctl", "agent-mail")
_DISCOVER_PRUNE_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", ".venv", "target", "build", "dist"}
)
_JUNK_EXACT_NAMES: frozenset[str] = frozenset({".DS_Store"})
_JUNK_DIR_NAMES: frozenset[str] = frozenset(
    {"tmp", "shots", ".shots", "judge", "screenshots"}
)
_JUNK_GLOB_PATTERNS: tuple[str, ...] = (
    "*.log",
    "*.orig",
    "*.rej",
    "*.tmp",
    "*.swp",
    "*.bak",
)
_DUPLICATE_SUFFIX_RE = re.compile(r" 2(\.[^./]+)?$")


@dataclass(frozen=True)
class ReviewEntry:
    """Single untracked, non-ignored entry discovered inside a git repository."""

    repo: str
    path: str
    cls: str
    size_bytes: int
    age_days: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize entry to the JSON report shape."""
        return {
            "repo": self.repo,
            "path": self.path,
            "class": self.cls,
            "size_bytes": self.size_bytes,
            "age_days": round(self.age_days, 3),
        }


def _resolve_home(cli_home: str | None) -> Path:
    if cli_home:
        return Path(cli_home)
    env_home = os.environ.get("SWEEPSMITH_HOME")
    if env_home:
        return Path(env_home)
    return Path.home()


def _resolve_state_dir(cli_state_dir: str | None, home: Path) -> Path:
    if cli_state_dir:
        return Path(cli_state_dir)
    env_state = os.environ.get("SWEEPSMITH_STATE_DIR")
    if env_state:
        return Path(env_state)
    return home / ".local" / "state" / "sweepsmith"


def classify(name_or_relpath: str) -> str:
    """Classify an untracked entry path or basename as 'junk' or 'work'."""
    cleaned = name_or_relpath.replace("\\", "/").rstrip("/")
    if not cleaned:
        return "work"
    parts = PurePosixPath(cleaned).parts
    if not parts:
        return "work"
    name = parts[-1]
    if name in _JUNK_EXACT_NAMES or name in _JUNK_DIR_NAMES:
        return "junk"
    if any(seg in _JUNK_DIR_NAMES for seg in parts[:-1]):
        return "junk"
    if any(fnmatch.fnmatchcase(name, pat) for pat in _JUNK_GLOB_PATTERNS):
        return "junk"
    if _DUPLICATE_SUFFIX_RE.search(name) is not None:
        return "junk"
    return "work"


def _should_skip_entry(rel_posix: str, skip_names: frozenset[str]) -> bool:
    norm = rel_posix.replace("\\", "/").rstrip("/")
    if not norm:
        return True
    parts = PurePosixPath(norm).parts
    for pat in skip_names:
        if "/" in pat:
            if norm == pat or norm.startswith(pat + "/"):
                return True
        elif pat in parts:
            return True
    return False


def _parse_untracked_status_z(stdout: str) -> list[str]:
    """Extract untracked paths from `git status --porcelain=v1 -z` output."""
    tokens = stdout.split("\x00")
    paths: list[str] = []
    idx = 0
    while idx < len(tokens):
        rec = tokens[idx]
        idx += 1
        if not rec or len(rec) < 4 or rec[2] != " ":
            continue
        xy = rec[:2]
        raw_path = rec[3:]
        if (xy[0] in ("R", "C") or xy[1] in ("R", "C")) and idx < len(tokens):
            idx += 1
        if xy == "??" and raw_path:
            paths.append(raw_path)
    return paths


def discover_git_repos(
    roots: Sequence[Path],
    *,
    home: Path,
    state_dir: Path,
    machine_config_path: Path | None,
    extra_protected: Iterable[Path],
    warnings: list[str],
) -> list[Path]:
    """Walk roots read-only without following symlinks to locate git repositories."""
    discovered: list[Path] = []
    seen_real: set[str] = set()
    extra_tuple = tuple(extra_protected)

    for root in roots:
        if not os.path.lexists(root):
            warnings.append(f"scan root does not exist: {root}")
            continue
        if root.is_symlink() or not root.is_dir():
            continue

        stack: list[Path] = [root]
        while stack:
            current = stack.pop()
            protected = is_protected(
                current,
                home=home,
                state_dir=state_dir,
                machine_config_path=machine_config_path,
                extra_protected=extra_tuple,
                roots=roots,
            )
            if protected:
                if not can_descend(
                    current,
                    home=home,
                    state_dir=state_dir,
                    machine_config_path=machine_config_path,
                    extra_protected=extra_tuple,
                    roots=roots,
                ):
                    continue
            else:
                git_marker = current / ".git"
                if (
                    os.path.lexists(git_marker)
                    and not git_marker.is_symlink()
                    and (git_marker.is_dir() or git_marker.is_file())
                ):
                    real_key = os.path.normpath(os.path.realpath(os.fspath(current)))
                    if real_key not in seen_real:
                        seen_real.add(real_key)
                        discovered.append(current)
                    continue

            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                warnings.append(f"cannot scan directory {current}: {exc}")
                continue

            for entry in entries:
                if entry.name in _DISCOVER_PRUNE_DIRS:
                    continue
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                sub = Path(entry.path)
                if can_descend(
                    sub,
                    home=home,
                    state_dir=state_dir,
                    machine_config_path=machine_config_path,
                    extra_protected=extra_tuple,
                    roots=roots,
                ):
                    stack.append(sub)

    discovered.sort(key=lambda p: os.fspath(p))
    return discovered


def collect_review_entries(
    roots: Sequence[Path],
    *,
    runner: Runner,
    machine: object,
    now: float,
    home: Path,
    state_dir: Path,
    machine_config_path: Path | None,
    warnings: list[str],
) -> tuple[int, list[ReviewEntry]]:
    """Collect and classify untracked non-ignored entries under roots."""
    extra_protected = getattr(machine, "protected", ())
    repos = discover_git_repos(
        roots,
        home=home,
        state_dir=state_dir,
        machine_config_path=machine_config_path,
        extra_protected=extra_protected,
        warnings=warnings,
    )

    configured_skip = tuple(
        s.strip().rstrip("/")
        for s in getattr(machine, "review_skip", ())
        if isinstance(s, str) and s.strip().rstrip("/")
    )
    skip_names = frozenset(DEFAULT_REVIEW_SKIP) | frozenset(configured_skip)

    entries: list[ReviewEntry] = []
    for repo in repos:
        repo_str = os.fspath(repo)
        res = runner.run(
            [
                "git",
                "-C",
                repo_str,
                "status",
                "--porcelain=v1",
                "-z",
                "--ignored=no",
                "-unormal",
            ]
        )
        if not res.ok:
            warnings.append(
                f"git status failed for {repo_str}: {res.reason or 'unknown error'}"
            )
            continue

        for raw_path in _parse_untracked_status_z(res.stdout):
            rel_posix = raw_path.replace("\\", "/").rstrip("/")
            if _should_skip_entry(rel_posix, skip_names):
                continue

            entry_path = repo / rel_posix
            size_bytes, size_err = measure_dir_bytes(entry_path, runner)
            if size_err is not None or size_bytes is None:
                warnings.append(
                    f"du failed for {entry_path}: {size_err or 'size unknown'}"
                )
                safe_size = 0
            else:
                safe_size = max(0, int(size_bytes))

            try:
                st = os.lstat(entry_path)
                age_days = max(0.0, (now - st.st_mtime) / 86400.0)
            except OSError as exc:
                warnings.append(f"cannot stat {entry_path}: {exc}")
                age_days = 0.0

            entries.append(
                ReviewEntry(
                    repo=repo_str,
                    path=raw_path,
                    cls=classify(raw_path),
                    size_bytes=safe_size,
                    age_days=age_days,
                )
            )

    entries.sort(
        key=lambda e: (e.repo, 0 if e.cls == "junk" else 1, -e.size_bytes, e.path)
    )
    return len(repos), entries


def build_review_dict(
    entries: Iterable[ReviewEntry],
    *,
    repos_scanned: int,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build the JSON-serializable review payload."""
    entry_tuple = tuple(entries)
    ts = generated_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    junk_bytes = sum(e.size_bytes for e in entry_tuple if e.cls == "junk")
    work_bytes = sum(e.size_bytes for e in entry_tuple if e.cls == "work")
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": ts,
        "repos_scanned": repos_scanned,
        "entries": [entry.to_dict() for entry in entry_tuple],
        "totals": {
            "junk_bytes": junk_bytes,
            "work_bytes": work_bytes,
        },
    }


def format_review_json(
    entries: Iterable[ReviewEntry],
    *,
    repos_scanned: int,
    generated_at: str | None = None,
    indent: int = 2,
) -> str:
    """Render review entries as formatted JSON."""
    payload = build_review_dict(
        entries, repos_scanned=repos_scanned, generated_at=generated_at
    )
    return json.dumps(payload, indent=indent, sort_keys=False) + "\n"


def format_review_text(
    entries: Iterable[ReviewEntry],
    *,
    repos_scanned: int,
    generated_at: str | None = None,
    warnings: Sequence[str] = (),
) -> str:
    """Render review entries grouped by repository as human-readable text."""
    entry_tuple = tuple(entries)
    ts = generated_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    repo_word = "repo" if repos_scanned == 1 else "repos"
    lines: list[str] = [
        f"sweepsmith review (read-only; no changes are made) - {ts}",
        f"Repos scanned: {repos_scanned} {repo_word}",
    ]

    if warnings:
        lines.append("")
        lines.append(f"Warnings ({len(warnings)}):")
        for warning in warnings:
            lines.append(f"  - {warning}")

    lines.append("")
    if not entry_tuple:
        lines.append(
            "  (no untracked non-ignored entries)" if repos_scanned > 0 else "  (none)"
        )
    else:
        ordered = sorted(
            entry_tuple,
            key=lambda e: (e.repo, 0 if e.cls == "junk" else 1, -e.size_bytes, e.path),
        )
        current_repo: str | None = None
        for entry in ordered:
            if entry.repo != current_repo:
                if current_repo is not None:
                    lines.append("")
                lines.append(f"Repo: {entry.repo}")
                current_repo = entry.repo
            lines.append(
                f"  [{entry.cls}] {format_bytes(entry.size_bytes)} "
                f"{entry.age_days:.1f}d {entry.path}"
            )

    junk_count = sum(1 for e in entry_tuple if e.cls == "junk")
    work_count = sum(1 for e in entry_tuple if e.cls == "work")
    junk_bytes = sum(e.size_bytes for e in entry_tuple if e.cls == "junk")
    work_bytes = sum(e.size_bytes for e in entry_tuple if e.cls == "work")

    lines.append("")
    lines.append(
        f"Review summary: {repos_scanned} {repo_word} scanned, "
        f"{junk_count} junk ({format_bytes(junk_bytes)}), "
        f"{work_count} work ({format_bytes(work_bytes)}) "
        "(read-only; no changes were made)."
    )
    return "\n".join(lines) + "\n"


def run_review(args: argparse.Namespace) -> int:
    """Execute the read-only review subcommand and write text or JSON to stdout."""
    home = _resolve_home(args.home)
    state_dir = _resolve_state_dir(args.state_dir, home)
    warnings: list[str] = []

    machine_path = Path(args.machine) if args.machine else None
    machine = load_machine_config(
        machine_path,
        home=home,
        warnings=warnings,
        warn_missing=bool(args.machine),
    )
    roots = resolve_scan_roots(args.roots, machine)

    runner = Runner()
    now = time.time()
    repos_scanned, entries = collect_review_entries(
        roots,
        runner=runner,
        machine=machine,
        now=now,
        home=home,
        state_dir=state_dir,
        machine_config_path=machine_path,
        warnings=warnings,
    )

    output = (
        format_review_json(entries, repos_scanned=repos_scanned)
        if args.json
        else format_review_text(
            entries, repos_scanned=repos_scanned, warnings=warnings
        )
    )
    sys.stdout.write(output)
    return 0


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith review`."""
    parser.add_argument(
        "--root",
        action="append",
        dest="roots",
        metavar="PATH",
        help=(
            "Root directory to scan for git repos "
            "(repeatable; defaults to machine.toml roots or cwd)."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON review report to stdout instead of human-readable text.",
    )
    parser.add_argument(
        "--machine",
        metavar="FILE",
        help="Path to machine.toml (overrides ~/.config/sweepsmith/machine.toml).",
    )
    parser.add_argument(
        "--state-dir",
        metavar="DIR",
        help="Override state directory used for built-in protection.",
    )
    parser.add_argument(
        "--home",
        metavar="DIR",
        help="Override home directory used for built-in protection and defaults.",
    )
    parser.set_defaults(func=run_review)


__all__ = [
    "COMMAND_HELP",
    "COMMAND_NAME",
    "DEFAULT_REVIEW_SKIP",
    "ReviewEntry",
    "build_review_dict",
    "classify",
    "collect_review_entries",
    "discover_git_repos",
    "format_review_json",
    "format_review_text",
    "register",
    "run_review",
]
