"""Read-only proof that a folder moved as a whole holds no unfinished work.

A run folder or a temp folder can hold a repository. Its name and age say nothing about
commits that were never pushed, changes that never reached the default branch, or edits that
were never committed, so each repository inside is judged before the folder may be a candidate.
Anything that cannot be read keeps the folder.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from time import monotonic as _monotonic
from typing import Any

from sweepsmith.detect import normalize_fs_path
from sweepsmith.exclude import same_name_key
from sweepsmith.gitstate import (
    inspect_repo_refs,
    inspect_worktree_status,
    is_commit_merged,
    is_commit_pushed,
    parse_worktree_porcelain,
)
from sweepsmith.model import ScanContext

MAX_WALK_ENTRIES = 1_000_000

_BORROWED_OBJECT_INFO_FILES = frozenset({"alternates", "packs", "commit-graph"})


@dataclass(frozen=True)
class FolderEvidence:
    """What was found inside a folder: newest change, and why it must stay (if it must)."""

    newest_mtime: float | None
    keep_reason: str | None = None


@dataclass(frozen=True)
class _Walk:
    newest_mtime: float | None
    repos: tuple[Path, ...]
    keep_reason: str | None = None


def _is_bare_repo(names: set[str]) -> bool:
    return {"HEAD", "objects", "refs"} <= names


def _walk(folder: Path, ctx: ScanContext, *, bare_ok: bool = False) -> _Walk:
    """Find every repository below folder and the newest mtime, without following symlinks.

    ``bare_ok``: package managers keep bare repositories in their caches, so there one says nothing.
    """
    exclude = getattr(ctx, "exclude", None)
    deadline = getattr(ctx, "deadline", None)
    repos: list[Path] = []
    seen = 0
    try:
        newest = os.lstat(folder).st_mtime
    except OSError as exc:
        return _Walk(None, (), f"unsure: cannot stat folder: {exc}")

    stack = [folder]
    while stack:
        current = stack.pop()
        names: set[str] = set()
        subdirs: list[Path] = []
        try:
            with os.scandir(current) as it:
                for entry in it:
                    seen += 1
                    names.add(entry.name)
                    st = entry.stat(follow_symlinks=False)
                    newest = max(newest, st.st_mtime)
                    if exclude and exclude.matches_name(entry.name):
                        return _Walk(newest, (), "holds an excluded path")
                    if entry.name == ".git":
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        subdirs.append(Path(entry.path))
        except OSError as exc:
            return _Walk(None, (), f"unsure: cannot look inside the folder: {exc}")
        if seen > MAX_WALK_ENTRIES:
            return _Walk(None, (), f"unsure: more than {MAX_WALK_ENTRIES} entries inside")
        if deadline is not None and _monotonic() >= deadline:
            return _Walk(None, (), "unsure: budget exceeded while looking inside the folder")
        if ".git" in names:
            repos.append(current)
        elif _is_bare_repo(names):
            if bare_ok:
                continue
            return _Walk(newest, (), "holds a bare git repository")
        stack.extend(subdirs)
    return _Walk(newest, tuple(sorted(repos)))


def _contains_configured_path(folder: Path, ctx: ScanContext) -> bool:
    """True when a scan root, a protected path or the state folder lies inside folder."""
    machine = ctx.machine
    configured = [
        *ctx.roots,
        *getattr(machine, "worktree_roots", ()),
        *getattr(machine, "factory_artifact_roots", ()),
        *getattr(machine, "backup_roots", ()),
        *getattr(machine, "protected", ()),
        ctx.state_dir,
    ]
    # In one spelling per name, as a Mac finds the folder under any case and Unicode form.
    bases = {same_name_key(normalize_fs_path(form)) for form in (folder, os.path.realpath(folder))}
    for raw in configured:
        for form in (raw, os.path.realpath(raw)):
            if any(same_name_key(normalize_fs_path(form)).startswith(base.rstrip("/") + "/") for base in bases):
                return True
    return False


def _borrows_every_object(repo: Path) -> bool:
    """True for a `git clone --shared` copy that holds no object of its own.

    Every commit such a copy can show lives in the repository it borrows from, so removing
    the copy cannot lose one.
    """
    objects = repo / ".git" / "objects"
    try:
        raw = (objects / "info" / "alternates").read_text(encoding="utf-8")
        sources = [line for line in raw.splitlines() if line.strip()]
        if not sources or any(
            not (objects / line).is_dir() if not os.path.isabs(line) else not os.path.isdir(line)
            for line in sources
        ):
            return False
        for base, _dirs, files in os.walk(objects, onerror=_raise):
            allowed = _BORROWED_OBJECT_INFO_FILES if Path(base).name == "info" else frozenset()
            if any(name not in allowed for name in files):
                return False
    except (OSError, UnicodeDecodeError):
        return False
    return True


def _hidden_from_status(repo: Path, ctx: ScanContext, here: str) -> str | None:
    """Reason to keep a repository whose `git status` cannot show all of its changes."""
    where = ctx.runner.run(
        ["git", "-C", os.fspath(repo), "rev-parse", "--show-toplevel", "--absolute-git-dir"]
    )
    lines = where.stdout.splitlines()
    if not where.ok or len(lines) != 2:
        return f"unsure: {where.reason or 'git does not say where the repository is'}"
    if os.path.realpath(lines[0]) != here:
        return "unsure: git looks at the files of another folder"
    try:
        # Its commits stay there when the submodule leaves the working tree.
        if os.listdir(os.path.join(lines[1], "modules")):
            return "holds the repository of a submodule"
    except FileNotFoundError:
        pass
    except OSError as exc:
        return f"unsure: cannot look for submodules: {exc}"

    index = ctx.runner.run(["git", "-C", os.fspath(repo), "ls-files", "-v", "-z"])
    if not index.ok:
        return f"unsure: {index.reason or 'git ls-files failed'}"
    for entry in index.stdout.split("\0"):
        tag, name = entry[:1], entry[2:]
        # Skipped files that are not there belong to a sparse checkout.
        if (tag == "S" or tag.islower()) and (
            "\ufffd" in name or os.path.lexists(os.path.join(repo, name))
        ):
            return "holds files whose changes git was told to hide"
    return None


def _raise(exc: OSError) -> None:
    raise exc


def _unfinished_work(repo: Path, ctx: ScanContext) -> str | None:
    """Reason why this repository or worktree must stay, or None when all of it has landed."""

    def unsure(detail: str | None) -> str:
        text = detail or "git state unknown"
        return text if text.startswith("unsure: ") else f"unsure: {text}"

    listing = ctx.runner.run(["git", "-C", os.fspath(repo), "worktree", "list", "--porcelain"])
    if not listing.ok:
        return unsure(listing.reason or "git worktree list failed")
    worktrees = parse_worktree_porcelain(listing.stdout)
    here = os.path.realpath(repo)
    own = next((wt for wt in worktrees if os.path.realpath(wt.path) == here), None)
    if own is None:
        return unsure("git does not list this folder as a worktree")
    if own.locked:
        return "holds a locked git worktree"

    if not (repo / ".git").is_dir():
        # The git provider judges it as an item of its own; moving the folder around it would
        # leave its repository pointing at nothing.
        return "holds a linked git worktree"

    status = inspect_worktree_status(repo, ctx.rules, None, ctx.runner)
    if status.unsure_reason is not None:
        return unsure(status.unsure_reason)
    if status.has_dirty or status.has_untracked:
        return "holds uncommitted changes"
    if status.ignored_blockers:
        return "holds ignored files that no tool rebuilds"

    hidden = _hidden_from_status(repo, ctx, here)
    if hidden is not None:
        return hidden

    if len(worktrees) > 1:
        return "holds a repository with linked worktrees"
    if _borrows_every_object(repo):
        return None

    refs = inspect_repo_refs(repo, ctx.runner)
    if refs.unsure_reason is not None:
        return unsure(refs.unsure_reason)
    pushed, err = is_commit_pushed(repo, own.head_sha, refs, ctx.runner)
    if err is not None:
        return unsure(err)
    if not pushed:
        return "holds unpushed commits"
    merged, err = is_commit_merged(repo, own.head_sha, refs, ctx.runner)
    if err is not None:
        return unsure(err)
    if not merged:
        return "holds commits that are not in the default branch"
    left = ctx.runner.run(
        [
            "git",
            "-C",
            os.fspath(repo),
            "for-each-ref",
            f"--no-merged={refs.default_remote_ref}",
            "--format=%(refname)",
        ]
    )
    if not left.ok:
        return unsure(left.reason or "git for-each-ref failed")
    names = [ln.strip() for ln in left.stdout.splitlines() if ln.strip()]
    if "refs/stash" in names:
        return "holds a git stash"
    if any(not name.startswith("refs/remotes/") for name in names):
        return "holds a branch or tag that is not in the default branch"

    # A commit made on a detached HEAD, or on a branch deleted since, is only in the reflog.
    # Without one, nothing tells that there was such a commit.
    git_dir = repo / ".git"
    if not (git_dir / "logs" / "HEAD").is_file() and not (git_dir / "reftable").is_dir():
        return unsure("the repository has no reflog")
    lost = ctx.runner.run(
        [
            "git",
            "-C",
            os.fspath(repo),
            "rev-list",
            "-n1",
            "--reflog",
            "--not",
            str(refs.default_remote_ref),
        ]
    )
    if not lost.ok:
        return unsure(lost.reason or "git rev-list failed")
    if lost.stdout.strip():
        return "the reflog names a commit that is not in the default branch"
    return None


def changed_since(folder: Path, ctx: Any) -> str | None:
    """Reason to keep a folder judged earlier in this scan, when something in it changed since."""
    walk = _walk(folder, ctx)
    if walk.keep_reason is not None:
        return walk.keep_reason
    if walk.newest_mtime is None or walk.newest_mtime >= ctx.now:
        return "changed while the scan ran"
    return None


def _has_remote(repo: Path) -> bool:
    try:
        return '[remote "' in (repo / ".git" / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def inspect_repos_inside(folder: Path, ctx: Any) -> tuple[str | None, str]:
    """(why a folder must stay, what is not known about it): a repository inside can be somebody's work.

    A tool's own clone often has no branch that git could compare, so a question without an answer
    keeps only a repository that has no other home; for the rest it is passed on.
    """
    walk = _walk(folder, ctx, bare_ok=True)
    if walk.keep_reason is not None:
        return walk.keep_reason, ""
    unknown = ""
    for repo in walk.repos:
        reason = _unfinished_work(repo, ctx)
        if reason is None:
            continue
        if not reason.startswith("unsure"):
            return reason, ""
        if not _has_remote(repo):
            return "holds a repository that has no remote", ""
        unknown = unknown or reason
    return None, unknown


def inspect_checkout(folder: Path, ctx: Any) -> str | None:
    """Why `git worktree remove` would lose something: it deletes ignored files without a word."""
    status = inspect_worktree_status(folder, ctx.rules, None, ctx.runner)
    if status.unsure_reason is not None:
        return f"unsure: {status.unsure_reason}"
    if status.has_dirty or status.has_untracked:
        return "holds uncommitted changes"
    if status.ignored_blockers:
        return "holds ignored files that no tool rebuilds"
    return None


def inspect_whole_folder(folder: Path, ctx: Any) -> FolderEvidence:
    """Judge a folder that would be moved as a whole; see the module text."""
    if _contains_configured_path(folder, ctx):
        return FolderEvidence(None, "holds a configured root or a protected path")
    exclude = getattr(ctx, "exclude", None)
    if exclude and exclude.reaches_into(folder):
        return FolderEvidence(None, "holds an excluded path")

    marker = folder / ".git"
    if marker.is_file():
        # The git provider lists and judges linked worktrees; one folder gets one verdict.
        return FolderEvidence(None, "git worktree: judged as a worktree item")

    walk = _walk(folder, ctx)
    if walk.keep_reason is not None:
        return FolderEvidence(walk.newest_mtime, walk.keep_reason)
    for repo in walk.repos:
        reason = _unfinished_work(repo, ctx)
        if reason is not None:
            return FolderEvidence(walk.newest_mtime, reason)
    return FolderEvidence(walk.newest_mtime)


__all__ = ["MAX_WALK_ENTRIES", "FolderEvidence", "changed_since", "inspect_checkout",
           "inspect_repos_inside", "inspect_whole_folder"]
