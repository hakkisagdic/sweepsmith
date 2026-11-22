"""Project-level activity measurement and git-ignore verification."""

from __future__ import annotations

import fnmatch
import os
import stat
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from time import monotonic as _monotonic

from sweepsmith.detect import normalize_fs_path
from sweepsmith.model import Cls, ScanContext
from sweepsmith.rules import Rule
from sweepsmith.run import DEFAULT_TIMEOUT_SECONDS

MAX_ACTIVITY_WALK_ENTRIES = 20_000

_FALLBACK_ARTIFACT_DIR_NAMES = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "target",
        "build",
        "dist",
        ".next",
        ".turbo",
        ".gradle",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".terraform",
        "bin",
        "obj",
    }
)


@dataclass(frozen=True)
class Activity:
    """Measured project/directory activity age in days, or None when unknown."""

    days: float | None
    reason: str = ""


@dataclass(frozen=True)
class GitIgnoreResult:
    """Result of verifying whether a path is ignored by git."""

    ignored: bool | None
    unsure_reason: str | None = None


def _is_equal_or_under(norm_path: str, norm_prefix: str) -> bool:
    if norm_prefix == "/":
        return norm_path.startswith("/")
    return norm_path == norm_prefix or norm_path.startswith(norm_prefix + "/")


def _has_git_marker(directory: Path) -> bool:
    git_marker = directory / ".git"
    try:
        st = os.lstat(git_marker)
        return stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)
    except OSError:
        return False


def _walk_up_for_git_marker(start: Path) -> Path | None:
    cur = start
    while True:
        if _has_git_marker(cur):
            return cur
        parent = cur.parent
        if parent == cur:
            return None
        cur = parent


def find_repo_root(path: Path, roots: Iterable[Path] | None = None) -> Path | None:
    """Return nearest ancestor containing .git, bounded by roots when provided."""
    if roots is None:
        abs_parent = Path(os.path.abspath(os.fspath(path))).parent
        found = _walk_up_for_git_marker(abs_parent)
        if found is not None:
            return found
        try:
            real_parent = Path(os.path.realpath(abs_parent))
        except OSError:
            return None
        if real_parent != abs_parent:
            return _walk_up_for_git_marker(real_parent)
        return None

    norm_roots = [normalize_fs_path(r) for r in roots]
    cur = path.parent
    while True:
        norm_cur = normalize_fs_path(cur)
        if norm_roots and not any(_is_equal_or_under(norm_cur, nr) for nr in norm_roots):
            break
        if _has_git_marker(cur):
            return cur
        if not norm_roots:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


def resolve_activity_unit(path: Path, roots: Iterable[Path]) -> tuple[Path, bool]:
    """Resolve the enclosing activity unit directory and whether it is a git repo."""
    repo_root = find_repo_root(path, roots)
    if repo_root is not None:
        return repo_root, True
    return path.parent, False


def _rel_posix(path: Path, root: Path) -> str | None:
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        norm_p = Path(normalize_fs_path(path))
        norm_r = Path(normalize_fs_path(root))
        try:
            rel = norm_p.relative_to(norm_r).as_posix()
        except ValueError:
            try:
                real_p = Path(os.path.realpath(path.parent)) / path.name
                real_r = Path(os.path.realpath(root))
                rel = real_p.relative_to(real_r).as_posix()
            except (OSError, ValueError):
                return None
    if not rel or rel == ".":
        return None
    return rel


def _has_glob_meta(pattern: str) -> bool:
    return any(ch in pattern for ch in "*?[")


def _collect_artifact_pruners(
    rules: Sequence[object],
) -> tuple[frozenset[str], tuple[str, ...], frozenset[str], tuple[str, ...]]:
    dir_exact: set[str] = set()
    dir_globs: list[str] = []
    file_exact: set[str] = set()
    file_globs: list[str] = []
    saw_fs_regenerable = False

    for rule in rules:
        if not isinstance(rule, Rule):
            continue
        if rule.provider != "fs" or rule.cls != Cls.REGENERABLE:
            continue
        saw_fs_regenerable = True
        entry_type = rule.find.entry_type
        for pat in rule.find.names:
            is_glob = _has_glob_meta(pat)
            if entry_type in ("dir", "any"):
                if is_glob:
                    if pat not in dir_globs:
                        dir_globs.append(pat)
                else:
                    dir_exact.add(pat)
            if entry_type in ("file", "any"):
                if is_glob:
                    if pat not in file_globs:
                        file_globs.append(pat)
                else:
                    file_exact.add(pat)

    if not saw_fs_regenerable:
        dir_exact.update(_FALLBACK_ARTIFACT_DIR_NAMES)

    return (
        frozenset(dir_exact),
        tuple(dir_globs),
        frozenset(file_exact),
        tuple(file_globs),
    )


def _matches_name(
    name: str, exact: frozenset[str], globs: tuple[str, ...]
) -> bool:
    if name in exact:
        return True
    return any(fnmatch.fnmatchcase(name, pat) for pat in globs)


def _remaining_timeout(ctx: ScanContext) -> tuple[float | None, bool]:
    deadline = getattr(ctx, "deadline", None)
    if deadline is None:
        return None, False
    remaining = deadline - _monotonic()
    if remaining <= 0:
        return None, True
    runner_timeout = float(getattr(ctx.runner, "timeout", DEFAULT_TIMEOUT_SECONDS))
    return min(runner_timeout, remaining), False


def check_git_ignored(
    path: Path,
    ctx: ScanContext,
    *,
    repo_root: Path | None = None,
) -> GitIgnoreResult:
    """Verify via read-only `git check-ignore -q` that path is ignored inside its repo."""
    root = repo_root if repo_root is not None else find_repo_root(path, None)
    if root is None:
        return GitIgnoreResult(ignored=True, unsure_reason=None)

    rel = _rel_posix(path, root)
    if rel is None:
        return GitIgnoreResult(
            ignored=None,
            unsure_reason="cannot resolve path relative to git repo",
        )

    cache = getattr(ctx, "_git_ignore_cache", None)
    cache_key = f"{normalize_fs_path(root)}\x00{rel}"
    if isinstance(cache, dict) and cache_key in cache:
        return cache[cache_key]

    call_timeout, expired = _remaining_timeout(ctx)
    if expired:
        return GitIgnoreResult(ignored=None, unsure_reason="scan budget exceeded")

    res = ctx.runner.run(
        ["git", "-C", os.fspath(root), "check-ignore", "-q", "--", rel],
        timeout=call_timeout,
    )
    if res.returncode == 0:
        outcome = GitIgnoreResult(ignored=True, unsure_reason=None)
    elif res.returncode == 1:
        outcome = GitIgnoreResult(ignored=False, unsure_reason=None)
    else:
        outcome = GitIgnoreResult(
            ignored=None,
            unsure_reason=res.reason or "git check-ignore failed",
        )

    if isinstance(cache, dict):
        cache[cache_key] = outcome
    return outcome


def _last_commit_timestamp(
    repo_root: Path,
    ctx: ScanContext,
) -> tuple[float | None, str | None]:
    call_timeout, expired = _remaining_timeout(ctx)
    if expired:
        return None, "scan budget exceeded"

    res = ctx.runner.run(
        ["git", "-C", os.fspath(repo_root), "log", "-1", "--format=%ct"],
        timeout=call_timeout,
    )
    if res.ok:
        raw = res.stdout.strip()
        if not raw:
            return None, "empty git log timestamp"
        try:
            return float(int(raw.splitlines()[0].strip())), None
        except ValueError:
            return None, f"invalid git log timestamp: {raw!r}"

    stderr_lower = res.stderr.lower()
    if res.returncode == 128 and (
        "does not have any commits yet" in stderr_lower
        or "bad default revision" in stderr_lower
    ):
        return None, None

    return None, res.reason or "git log failed"


def _newest_non_artifact_mtime(
    unit_root: Path,
    ctx: ScanContext,
    *,
    cap: int,
) -> tuple[float | None, str | None]:
    dir_exact, dir_globs, file_exact, file_globs = _collect_artifact_pruners(
        getattr(ctx, "rules", ())
    )
    stack: list[Path] = [unit_root]
    seen_entries = 0
    newest_mtime: float | None = None

    while stack:
        _, expired = _remaining_timeout(ctx)
        if expired:
            return None, "scan budget exceeded"

        cur_dir = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    seen_entries += 1
                    if seen_entries > cap:
                        return None, f"activity walk cap exceeded ({cap} entries)"
                    if seen_entries % 256 == 0:
                        _, expired = _remaining_timeout(ctx)
                        if expired:
                            return None, "scan budget exceeded"
                    if entry.name == ".git":
                        continue
                    try:
                        if entry.is_symlink():
                            continue
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError as exc:
                        return None, f"cannot inspect {entry.path}: {exc}"

                    if is_dir:
                        if _matches_name(entry.name, dir_exact, dir_globs):
                            continue
                        stack.append(Path(entry.path))
                        continue

                    if _matches_name(entry.name, file_exact, file_globs):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        return None, f"cannot stat {entry.path}: {exc}"
                    newest_mtime = (
                        st.st_mtime
                        if newest_mtime is None
                        else max(newest_mtime, st.st_mtime)
                    )
        except OSError as exc:
            return None, f"cannot scan {cur_dir}: {exc}"

    return newest_mtime, None


def repo_activity(
    path: Path,
    ctx: ScanContext,
    *,
    max_entries: int | None = None,
) -> Activity:
    """Measure newest project/directory activity age in days, fail-closed on unsure."""
    unit_root, is_git_repo = resolve_activity_unit(path, ctx.roots)
    cap = MAX_ACTIVITY_WALK_ENTRIES if max_entries is None else int(max_entries)

    cache = getattr(ctx, "_activity_cache", None)
    cache_key = f"{normalize_fs_path(unit_root)}:{int(is_git_repo)}:{cap}"
    if isinstance(cache, dict) and cache_key in cache:
        return cache[cache_key]

    def store(result: Activity) -> Activity:
        if isinstance(cache, dict):
            cache[cache_key] = result
        return result

    _, expired = _remaining_timeout(ctx)
    if expired:
        return store(Activity(days=None, reason="scan budget exceeded"))

    commit_ts: float | None = None
    if is_git_repo:
        commit_ts, git_err = _last_commit_timestamp(unit_root, ctx)
        if git_err is not None:
            return store(Activity(days=None, reason=git_err))

    newest_file_mtime, walk_err = _newest_non_artifact_mtime(unit_root, ctx, cap=cap)
    if walk_err is not None:
        return store(Activity(days=None, reason=walk_err))

    candidates = [t for t in (commit_ts, newest_file_mtime) if t is not None]
    if candidates:
        newest_ts = max(candidates)
    else:
        try:
            newest_ts = os.lstat(unit_root).st_mtime
        except OSError as exc:
            return store(Activity(days=None, reason=f"cannot stat {unit_root}: {exc}"))

    days = max(0.0, (ctx.now - newest_ts) / 86400.0)
    return store(Activity(days=days, reason=""))


__all__ = [
    "MAX_ACTIVITY_WALK_ENTRIES",
    "Activity",
    "GitIgnoreResult",
    "check_git_ignored",
    "find_repo_root",
    "repo_activity",
    "resolve_activity_unit",
]
