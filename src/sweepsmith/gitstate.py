"""Read-only git state inspection and worktree classification helpers."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from sweepsmith.config import RepoConfig, matches_repo_glob
from sweepsmith.detect import find_present_markers
from sweepsmith.model import ActionKind, ActionSpec, Cls, Item
from sweepsmith.rules import Rule
from sweepsmith.run import Runner

TO_TRASH_KIND = "to Trash"
RECENT_AGE_HOURS = 24.0

WORKTREE_FLAG_ORDER: tuple[str, ...] = (
    "merged",
    "pushed",
    "clean",
    "dirty",
    "unpushed",
    "ignored-authored",
    "locked",
    "in-use",
    "recent",
    "prunable",
)

UNCONDITIONAL_REBUILDABLE_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "dist",
        ".gradle",
        ".next",
        ".cache",
        ".pytest_cache",
        "DerivedData",
    }
)

MARKER_REBUILDABLE_DIRS: dict[str, tuple[str, ...]] = {
    "target": ("Cargo.toml",),
}


@dataclass(frozen=True)
class GitActionSpec(ActionSpec):
    """Action descriptor supporting sweepsmith's non-destructive 'to Trash' action."""

    kind: str = ActionKind.REPORT  # type: ignore[assignment]
    argv: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        argv = tuple(self.argv)
        object.__setattr__(self, "argv", argv)
        if self.kind == TO_TRASH_KIND:
            object.__setattr__(self, "kind", TO_TRASH_KIND)
            if argv:
                raise ValueError(f"ActionSpec kind {TO_TRASH_KIND!r} must have empty argv")
            return
        super().__post_init__()


@dataclass(frozen=True)
class GitItem(Item):
    """Git worktree or local branch item carrying worktree state flags and ignored details."""

    repo: str = field(default="", kw_only=True)
    branch: str | None = field(default=None, kw_only=True)
    trash_first: tuple[str, ...] = field(default=(), kw_only=True)
    ignored_blockers: tuple[str, ...] = field(default=(), kw_only=True)
    flags: tuple[str, ...] = field(default=(), kw_only=True)
    merged: bool = field(default=False, kw_only=True)
    pushed: bool = field(default=False, kw_only=True)
    clean: bool = field(default=False, kw_only=True)
    dirty: bool = field(default=False, kw_only=True)
    unpushed: bool = field(default=False, kw_only=True)
    ignored_authored: bool = field(default=False, kw_only=True)
    locked: bool = field(default=False, kw_only=True)
    in_use: bool = field(default=False, kw_only=True)
    recent: bool = field(default=False, kw_only=True)
    prunable: bool = field(default=False, kw_only=True)

    def __post_init__(self) -> None:
        super().__post_init__()
        object.__setattr__(self, "trash_first", tuple(self.trash_first))
        object.__setattr__(self, "ignored_blockers", tuple(self.ignored_blockers))
        object.__setattr__(self, "flags", tuple(self.flags))

    def state_flags_dict(self) -> dict[str, bool]:
        """Return mapping of all worktree state flags to boolean values."""
        return {
            "merged": self.merged,
            "pushed": self.pushed,
            "clean": self.clean,
            "dirty": self.dirty,
            "unpushed": self.unpushed,
            "ignored-authored": self.ignored_authored,
            "locked": self.locked,
            "in-use": self.in_use,
            "recent": self.recent,
            "prunable": self.prunable,
        }

    def to_dict(self, category: str | None = None) -> dict[str, Any]:
        payload = super().to_dict(category=category)
        payload["repo"] = self.repo
        payload["branch"] = self.branch
        payload["trash_first"] = list(self.trash_first)
        payload["ignored_blockers"] = list(self.ignored_blockers)
        payload["flags"] = list(self.flags)
        payload["state_flags"] = self.state_flags_dict()
        return payload


def compute_worktree_flags(
    *,
    merged: bool = False,
    pushed: bool = False,
    clean: bool = False,
    dirty: bool = False,
    unpushed: bool = False,
    ignored_authored: bool = False,
    locked: bool = False,
    in_use: bool = False,
    recent: bool = False,
    prunable: bool = False,
) -> tuple[str, ...]:
    """Return active worktree flag names in canonical display order."""
    mapping = {
        "merged": merged,
        "pushed": pushed,
        "clean": clean,
        "dirty": dirty,
        "unpushed": unpushed,
        "ignored-authored": ignored_authored,
        "locked": locked,
        "in-use": in_use,
        "recent": recent,
        "prunable": prunable,
    }
    return tuple(name for name in WORKTREE_FLAG_ORDER if mapping[name])


@dataclass(frozen=True)
class RawWorktree:
    """Parsed stanza from `git worktree list --porcelain`."""

    path: Path
    head_sha: str | None = None
    branch_ref: str | None = None
    detached: bool = False
    bare: bool = False
    locked: bool = False
    locked_reason: str = ""
    prunable: bool = False
    prunable_reason: str = ""


@dataclass(frozen=True)
class BranchRefInfo:
    """Metadata for one local branch from `git for-each-ref`."""

    refname: str
    short_name: str
    sha: str
    upstream: str
    committer_ts: float


@dataclass(frozen=True)
class RepoRefsState:
    """Repository-wide branch and remote-tracking reference state."""

    remote_name: str
    default_remote_ref: str | None
    local_branches: tuple[BranchRefInfo, ...]
    remote_refs: dict[str, str]
    merged_local_refs: frozenset[str]
    unsure_reason: str | None = None


@dataclass(frozen=True)
class WorktreeStatusResult:
    """Parsed `git status --porcelain --ignored=matching -z` classification."""

    has_dirty: bool
    has_untracked: bool
    trash_first: tuple[str, ...]
    ignored_blockers: tuple[str, ...]
    blocker_labels: tuple[str, ...]
    unsure_reason: str | None = None


def parse_worktree_porcelain(stdout: str) -> list[RawWorktree]:
    """Parse `git worktree list --porcelain` output into RawWorktree records."""
    stanzas: list[RawWorktree] = []
    current: dict[str, Any] | None = None

    def flush() -> None:
        nonlocal current
        if current is None:
            return
        stanzas.append(
            RawWorktree(
                path=Path(current["path"]),
                head_sha=current.get("head_sha"),
                branch_ref=current.get("branch_ref"),
                detached=bool(current.get("detached", False)),
                bare=bool(current.get("bare", False)),
                locked=bool(current.get("locked", False)),
                locked_reason=str(current.get("locked_reason", "")),
                prunable=bool(current.get("prunable", False)),
                prunable_reason=str(current.get("prunable_reason", "")),
            )
        )
        current = None

    for line in stdout.splitlines():
        if not line.strip():
            flush()
            continue
        if line.startswith("worktree "):
            flush()
            current = {"path": line[len("worktree ") :]}
            continue
        if current is None:
            continue
        if line.startswith("HEAD "):
            current["head_sha"] = line[len("HEAD ") :].strip()
        elif line.startswith("branch "):
            current["branch_ref"] = line[len("branch ") :].strip()
        elif line == "detached":
            current["detached"] = True
        elif line == "bare":
            current["bare"] = True
        elif line == "locked":
            current["locked"] = True
        elif line.startswith("locked "):
            current["locked"] = True
            current["locked_reason"] = line[len("locked ") :].strip()
        elif line == "prunable":
            current["prunable"] = True
        elif line.startswith("prunable "):
            current["prunable"] = True
            current["prunable_reason"] = line[len("prunable ") :].strip()

    flush()
    return stanzas


def check_merge_base_ancestor(
    repo: Path,
    ancestor: str,
    descendant: str,
    runner: Runner,
) -> tuple[bool | None, str | None]:
    """Run `git merge-base --is-ancestor`, distinguishing exit 1 (False) from error."""
    res = runner.run(
        ["git", "-C", os.fspath(repo), "merge-base", "--is-ancestor", ancestor, descendant]
    )
    if res.returncode == 0:
        return True, None
    if res.returncode == 1:
        return False, None
    return None, res.reason or f"merge-base failed for {ancestor} -> {descendant}"


def _parse_ls_remote_heads(stdout: str) -> dict[str, str]:
    heads: dict[str, str] = {}
    for line in stdout.splitlines():
        parts = line.strip().split("\t", 1)
        if len(parts) == 2 and parts[1].startswith("refs/heads/"):
            heads[parts[1]] = parts[0]
    return heads


def inspect_repo_refs(
    repo: Path,
    runner: Runner,
    *,
    real_mode: bool = False,
) -> RepoRefsState:
    """Inspect local branches, remote tracking refs, and remote HEAD without mutating repo."""
    repo_str = os.fspath(repo)
    ref_res = runner.run(
        [
            "git",
            "-C",
            repo_str,
            "for-each-ref",
            "--format=%(refname)\t%(objectname)\t%(upstream:short)\t%(committerdate:unix)\t%(symref)",
            "refs/heads",
            "refs/remotes",
        ]
    )
    if not ref_res.ok:
        return RepoRefsState(
            remote_name="origin",
            default_remote_ref=None,
            local_branches=(),
            remote_refs={},
            merged_local_refs=frozenset(),
            unsure_reason=ref_res.reason or "git for-each-ref failed",
        )

    local_branches: list[BranchRefInfo] = []
    remote_refs: dict[str, str] = {}
    remote_heads: dict[str, str] = {}
    remote_names: set[str] = set()

    for line in ref_res.stdout.splitlines():
        if not line:
            continue
        fields = line.split("\t")
        while len(fields) < 5:
            fields.append("")
        refname, sha, upstream, ts_raw, symref = fields[:5]
        if refname.startswith("refs/heads/"):
            try:
                committer_ts = float(ts_raw) if ts_raw else 0.0
            except ValueError:
                committer_ts = 0.0
            local_branches.append(
                BranchRefInfo(
                    refname=refname,
                    short_name=refname[len("refs/heads/") :],
                    sha=sha,
                    upstream=upstream,
                    committer_ts=committer_ts,
                )
            )
        elif refname.startswith("refs/remotes/"):
            tail = refname[len("refs/remotes/") :]
            remote_part, _, branch_part = tail.partition("/")
            if remote_part:
                remote_names.add(remote_part)
            if branch_part == "HEAD" or symref:
                if symref:
                    remote_heads[remote_part] = symref
            elif branch_part:
                remote_refs[refname] = sha

    remote_name = "origin" if ("origin" in remote_names or "origin" in remote_heads or not remote_names) else min(remote_names)

    # Resolve refs/remotes/<remote>/HEAD via symbolic-ref first.
    sym_ref_name = f"refs/remotes/{remote_name}/HEAD"
    sym_res = runner.run(["git", "-C", repo_str, "symbolic-ref", "-q", sym_ref_name])
    default_remote_ref: str | None = None
    if sym_res.ok and sym_res.stdout.strip():
        default_remote_ref = sym_res.stdout.strip()
    elif remote_name in remote_heads:
        default_remote_ref = remote_heads[remote_name]
    elif sym_res.returncode not in (0, 1):
        return RepoRefsState(
            remote_name=remote_name,
            default_remote_ref=None,
            local_branches=tuple(local_branches),
            remote_refs=remote_refs,
            merged_local_refs=frozenset(),
            unsure_reason=sym_res.reason or f"symbolic-ref failed for {sym_ref_name}",
        )

    if real_mode:
        ls_res = runner.run(
            ["git", "-C", repo_str, "ls-remote", "--quiet", "--heads", remote_name]
        )
        if not ls_res.ok:
            return RepoRefsState(
                remote_name=remote_name,
                default_remote_ref=default_remote_ref,
                local_branches=tuple(local_branches),
                remote_refs=remote_refs,
                merged_local_refs=frozenset(),
                unsure_reason=f"fetch failed ({ls_res.reason or 'ls-remote failed'})",
            )
        live_heads = _parse_ls_remote_heads(ls_res.stdout)
        if default_remote_ref is not None:
            prefix = f"refs/remotes/{remote_name}/"
            if default_remote_ref.startswith(prefix):
                remote_branch_short = default_remote_ref[len(prefix) :]
                live_sha = live_heads.get(f"refs/heads/{remote_branch_short}")
                local_tracking_sha = remote_refs.get(default_remote_ref)
                if live_sha is not None and local_tracking_sha is not None and live_sha != local_tracking_sha:
                    return RepoRefsState(
                        remote_name=remote_name,
                        default_remote_ref=default_remote_ref,
                        local_branches=tuple(local_branches),
                        remote_refs=remote_refs,
                        merged_local_refs=frozenset(),
                        unsure_reason=f"remote default branch {remote_name}/{remote_branch_short} moved since last fetch",
                    )

    if not default_remote_ref:
        return RepoRefsState(
            remote_name=remote_name,
            default_remote_ref=None,
            local_branches=tuple(local_branches),
            remote_refs=remote_refs,
            merged_local_refs=frozenset(),
            unsure_reason=f"missing remote HEAD ({sym_ref_name})",
        )

    if default_remote_ref not in remote_refs:
        return RepoRefsState(
            remote_name=remote_name,
            default_remote_ref=None,
            local_branches=tuple(local_branches),
            remote_refs=remote_refs,
            merged_local_refs=frozenset(),
            unsure_reason=f"missing remote HEAD target ({default_remote_ref})",
        )

    merged_res = runner.run(
        [
            "git",
            "-C",
            repo_str,
            "branch",
            "--list",
            "--format=%(refname)",
            "--merged",
            default_remote_ref,
        ]
    )
    if not merged_res.ok:
        return RepoRefsState(
            remote_name=remote_name,
            default_remote_ref=default_remote_ref,
            local_branches=tuple(local_branches),
            remote_refs=remote_refs,
            merged_local_refs=frozenset(),
            unsure_reason=merged_res.reason or "git branch --list --merged failed",
        )

    merged_local_refs = frozenset(
        line.strip() for line in merged_res.stdout.splitlines() if line.strip()
    )
    return RepoRefsState(
        remote_name=remote_name,
        default_remote_ref=default_remote_ref,
        local_branches=tuple(local_branches),
        remote_refs=remote_refs,
        merged_local_refs=merged_local_refs,
        unsure_reason=None,
    )


def is_commit_pushed(
    repo: Path,
    sha: str | None,
    refs_state: RepoRefsState,
    runner: Runner,
    *,
    preferred_remote_ref: str | None = None,
) -> tuple[bool | None, str | None]:
    """Return True if sha is reachable from at least one remote-tracking ref."""
    if not sha or sha == "0" * 40:
        return False, None
    if not refs_state.remote_refs:
        return False, None
    if sha in refs_state.remote_refs.values():
        return True, None

    ordered_refs: list[str] = []
    seen: set[str] = set()
    for candidate in (preferred_remote_ref, refs_state.default_remote_ref):
        if candidate and candidate in refs_state.remote_refs and candidate not in seen:
            ordered_refs.append(candidate)
            seen.add(candidate)
    for refname in sorted(refs_state.remote_refs):
        if refname not in seen:
            ordered_refs.append(refname)
            seen.add(refname)

    for refname in ordered_refs:
        ans, err = check_merge_base_ancestor(repo, sha, refname, runner)
        if err is not None:
            return None, err
        if ans:
            return True, None
    return False, None


def is_commit_merged(
    repo: Path,
    target_ref_or_sha: str | None,
    refs_state: RepoRefsState,
    runner: Runner,
) -> tuple[bool | None, str | None]:
    """Return True if target_ref_or_sha is merged into the default remote branch."""
    if not target_ref_or_sha or target_ref_or_sha == "0" * 40:
        return False, None
    if refs_state.default_remote_ref is None:
        return None, refs_state.unsure_reason or "missing remote HEAD"
    if target_ref_or_sha in refs_state.merged_local_refs:
        return True, None
    return check_merge_base_ancestor(
        repo, target_ref_or_sha, refs_state.default_remote_ref, runner
    )


def _is_dir_non_empty(dir_path: Path) -> tuple[bool, str | None]:
    """Return True if dir_path recursively contains any file, symlink, or special entry."""
    stack: list[Path] = [dir_path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            return True, None
                        stack.append(Path(entry.path))
                    except OSError as exc:
                        return False, f"cannot inspect ignored entry {entry.path}: {exc}"
        except OSError as exc:
            return False, f"cannot inspect ignored directory {current}: {exc}"
    return False, None


def _matches_custom_regenerable_rule(
    entry_path: Path,
    rel_posix: str,
    is_dir: bool,
    rules: Sequence[Rule],
) -> bool:
    """Match an ignored entry against regenerable rules from the rules catalog."""
    name = entry_path.name
    for rule in rules:
        if not isinstance(rule, Rule) or rule.cls != Cls.REGENERABLE:
            continue
        if rule.provider not in {"fs", "git"}:
            continue
        if rule.find.entry_type == "dir" and not is_dir:
            continue
        if rule.find.entry_type == "file" and is_dir:
            continue

        matched = bool(
            rule.find.subpaths
            and any(rel_posix == sp or rel_posix.startswith(sp + "/") for sp in rule.find.subpaths)
        )
        if (
            not matched
            and rule.find.names
            and any(fnmatch.fnmatchcase(name, pat) for pat in rule.find.names)
        ):
            matched = True
        if not matched:
            continue

        # Default marker-bearing names that are unconditional in worktree policy are handled above,
        # while target is handled by MARKER_REBUILDABLE_DIRS. Other rules honor `beside`.
        if name in UNCONDITIONAL_REBUILDABLE_DIRS or name in MARKER_REBUILDABLE_DIRS:
            continue
        if rule.find.beside and not find_present_markers(entry_path.parent, rule.find.beside):
            continue
        return True
    return False


def _is_rebuildable_ignored(
    wt_path: Path,
    entry_path: Path,
    rel_posix: str,
    is_dir: bool,
    rules: Sequence[Rule],
    repo_cfg: RepoConfig | None,
) -> bool:
    """Return True if an ignored entry is rebuildable per owner rule and safe to trash first."""
    if repo_cfg is not None and any(matches_repo_glob(rel_posix, pat) for pat in repo_cfg.keep):
        return False

    parts = PurePosixPath(rel_posix).parts
    for idx, part in enumerate(parts[:-1]):
        if part in UNCONDITIONAL_REBUILDABLE_DIRS:
            return True
        if part in MARKER_REBUILDABLE_DIRS:
            ancestor_parent = wt_path.joinpath(*parts[:idx]) if idx > 0 else wt_path
            if find_present_markers(ancestor_parent, MARKER_REBUILDABLE_DIRS[part]):
                return True

    if is_dir:
        name = entry_path.name
        if name in UNCONDITIONAL_REBUILDABLE_DIRS:
            return True
        if name in MARKER_REBUILDABLE_DIRS:
            markers = MARKER_REBUILDABLE_DIRS[name]
            return bool(find_present_markers(entry_path.parent, markers))

    if repo_cfg is not None and any(
        matches_repo_glob(rel_posix, pat) for pat in repo_cfg.outputs
    ):
        return True

    return _matches_custom_regenerable_rule(entry_path, rel_posix, is_dir, rules)


def _parse_status_z(stdout: str) -> list[tuple[str, str]]:
    """Parse `git status --porcelain --ignored=matching -z` into (XY, raw_path) pairs."""
    tokens = stdout.split("\x00")
    records: list[tuple[str, str]] = []
    idx = 0
    while idx < len(tokens):
        rec = tokens[idx]
        idx += 1
        if not rec:
            continue
        if len(rec) < 4 or rec[2] != " ":
            continue
        xy = rec[:2]
        raw_path = rec[3:]
        records.append((xy, raw_path))
        if (xy[0] in ("R", "C") or xy[1] in ("R", "C")) and idx < len(tokens):
            # Rename/copy entries emit an extra NUL-terminated source path right after destination.
            idx += 1
    return records


def inspect_worktree_status(
    wt_path: Path,
    rules: Sequence[Rule],
    repo_cfg: RepoConfig | None,
    runner: Runner,
    *,
    display_wt_path: Path | None = None,
) -> WorktreeStatusResult:
    """Inspect porcelain status and classify ignored entries in a worktree."""
    res = runner.run(
        [
            "git",
            "-C",
            os.fspath(wt_path),
            "status",
            "--porcelain",
            "--ignored=matching",
            # The user's git settings may hide untracked files or submodule changes.
            "--untracked-files=normal",
            "--ignore-submodules=none",
            "-z",
        ]
    )
    if not res.ok:
        return WorktreeStatusResult(
            has_dirty=False,
            has_untracked=False,
            trash_first=(),
            ignored_blockers=(),
            blocker_labels=(),
            unsure_reason=res.reason or "git status failed",
        )

    base_display = display_wt_path if display_wt_path is not None else wt_path
    has_dirty = False
    has_untracked = False
    trash_first_paths: list[str] = []
    blocker_paths: list[str] = []
    blocker_labels: list[str] = []

    for xy, raw_path in _parse_status_z(res.stdout):
        if xy == "??":
            has_untracked = True
            continue
        if xy != "!!":
            has_dirty = True
            continue

        had_slash = raw_path.endswith("/")
        rel_posix = raw_path.rstrip("/")
        if not rel_posix:
            continue
        entry_path = wt_path / rel_posix
        display_entry = base_display / rel_posix

        try:
            is_link = entry_path.is_symlink()
            is_dir = not is_link and (had_slash or entry_path.is_dir())
        except OSError as exc:
            return WorktreeStatusResult(
                has_dirty=has_dirty,
                has_untracked=has_untracked,
                trash_first=(),
                ignored_blockers=(),
                blocker_labels=(),
                unsure_reason=f"cannot stat ignored path {entry_path}: {exc}",
            )

        if _is_rebuildable_ignored(wt_path, entry_path, rel_posix, is_dir, rules, repo_cfg):
            trash_first_paths.append(os.fspath(display_entry))
            continue

        if is_dir:
            non_empty, dir_err = _is_dir_non_empty(entry_path)
            if dir_err is not None:
                return WorktreeStatusResult(
                    has_dirty=has_dirty,
                    has_untracked=has_untracked,
                    trash_first=(),
                    ignored_blockers=(),
                    blocker_labels=(),
                    unsure_reason=dir_err,
                )
            if not non_empty:
                continue

        blocker_paths.append(os.fspath(display_entry))
        blocker_labels.append(f"{rel_posix}/" if is_dir else rel_posix)

    return WorktreeStatusResult(
        has_dirty=has_dirty,
        has_untracked=has_untracked,
        trash_first=tuple(sorted(dict.fromkeys(trash_first_paths))),
        ignored_blockers=tuple(dict.fromkeys(blocker_paths)),
        blocker_labels=tuple(dict.fromkeys(blocker_labels)),
        unsure_reason=None,
    )


def measure_worktree_mtime(wt_path: Path) -> tuple[float | None, str | None]:
    """Return newest mtime inside wt_path without following symlinks, or unsure reason."""
    try:
        root_st = os.lstat(wt_path)
    except OSError as exc:
        return None, f"cannot stat worktree {wt_path}: {exc}"

    newest = root_st.st_mtime
    stack: list[Path] = [wt_path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        return None, f"cannot stat {entry.path}: {exc}"
                    newest = max(newest, st.st_mtime)
                    if not entry.is_symlink() and entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
        except OSError as exc:
            return None, f"cannot scan directory {current}: {exc}"
    return newest, None


def measure_dir_bytes(path: Path, runner: Runner) -> tuple[int | None, str | None]:
    """Measure directory byte size via allowlisted `du -skP`, returning unsure on failure."""
    res = runner.run(["du", "-skP", os.fspath(path)])
    if not res.ok:
        return None, res.reason or "du failed"

    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not lines:
        return None, "empty du output"

    first_token = lines[-1].split()[0]
    try:
        kb = int(first_token)
    except ValueError:
        return None, f"invalid du output: {first_token!r}"
    if kb < 0:
        return None, f"negative du output: {kb}"
    return kb * 1024, None


def map_display_path(raw_path: Path, roots: Sequence[Path]) -> Path:
    """Map realpath returned by git back onto caller's lexical root prefix when matching."""
    real_str = os.path.normpath(os.path.realpath(os.fspath(raw_path)))
    for root in roots:
        root_abs = os.path.normpath(os.path.abspath(os.fspath(root)))
        root_real = os.path.normpath(os.path.realpath(root_abs))
        if real_str == root_real:
            return Path(root_abs)
        if root_real != "/" and real_str.startswith(root_real + "/"):
            suffix = real_str[len(root_real) :]
            return Path(root_abs + suffix)
    raw_abs = os.path.normpath(os.path.abspath(os.fspath(raw_path)))
    if (
        not any(os.path.abspath(os.fspath(r)).startswith("/private/") for r in roots)
        and raw_abs.startswith(("/private/var/", "/private/tmp/"))
    ):
        return Path(raw_abs[len("/private") :])
    return Path(raw_abs)


__all__ = [
    "MARKER_REBUILDABLE_DIRS",
    "RECENT_AGE_HOURS",
    "TO_TRASH_KIND",
    "UNCONDITIONAL_REBUILDABLE_DIRS",
    "WORKTREE_FLAG_ORDER",
    "BranchRefInfo",
    "GitActionSpec",
    "GitItem",
    "RawWorktree",
    "RepoRefsState",
    "WorktreeStatusResult",
    "check_merge_base_ancestor",
    "compute_worktree_flags",
    "inspect_repo_refs",
    "inspect_worktree_status",
    "is_commit_merged",
    "is_commit_pushed",
    "map_display_path",
    "measure_dir_bytes",
    "measure_worktree_mtime",
    "parse_worktree_porcelain",
]
