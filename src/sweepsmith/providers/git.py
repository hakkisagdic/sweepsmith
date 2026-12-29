"""Read-only git provider classifying linked worktrees and reporting local branches."""

from __future__ import annotations

import dataclasses
import fnmatch
import os
import threading
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from sweepsmith.config import RepoConfig, load_repo_config, matches_repo_glob
from sweepsmith.detect import is_symlink_escaping, normalize_fs_path
from sweepsmith.engine import can_descend, is_protected
from sweepsmith.gitstate import (
    RECENT_AGE_HOURS,
    TO_TRASH_KIND,
    UNCONDITIONAL_REBUILDABLE_DIRS,
    BranchRefInfo,
    GitActionSpec,
    GitItem,
    RawWorktree,
    RepoRefsState,
    compute_worktree_flags,
    inspect_repo_refs,
    inspect_worktree_status,
    is_commit_merged,
    is_commit_pushed,
    map_display_path,
    measure_dir_bytes,
    measure_worktree_mtime,
    parse_worktree_porcelain,
)
from sweepsmith.model import (
    ActionKind,
    ActionSpec,
    Cls,
    Item,
    ScanContext,
    Verdict,
    make_item_id,
)

_GLOB_CHARS = frozenset("*?[")


def _has_glob(pattern: str) -> bool:
    return any(ch in pattern for ch in _GLOB_CHARS)


def _pattern_variants(raw_pattern: str) -> set[str]:
    norm = os.path.normpath(os.path.abspath(raw_pattern))
    variants = {norm, normalize_fs_path(norm)}
    parent = os.path.dirname(norm)
    base = os.path.basename(norm)
    if parent and os.path.exists(parent):
        try:
            real_parent = os.path.realpath(parent)
            joined = os.path.normpath(os.path.join(real_parent, base)) if base else real_parent
            variants.add(joined)
            variants.add(normalize_fs_path(joined))
        except OSError:
            pass
    return variants


def _path_variants(target: Path) -> set[str]:
    raw = os.fspath(target)
    norm = os.path.normpath(os.path.abspath(raw))
    variants = {norm, normalize_fs_path(norm)}
    try:
        real = os.path.normpath(os.path.realpath(raw))
        variants.add(real)
        variants.add(normalize_fs_path(real))
    except OSError:
        pass
    return variants


def _matches_protected_entry(target: Path, raw_entry: Path | str) -> bool:
    pat = os.fspath(raw_entry).strip()
    if not pat:
        return False

    name = target.name
    if not Path(pat).is_absolute() and "/" not in pat and "\\" not in pat:
        if _has_glob(pat):
            return fnmatch.fnmatchcase(name, pat)
        return name == pat or name.startswith(pat)

    t_variants = _path_variants(target)
    p_variants = _pattern_variants(pat)
    if _has_glob(pat):
        for tv in t_variants:
            for pv in p_variants:
                if fnmatch.fnmatchcase(tv, pv):
                    return True
                cur = tv
                while "/" in cur and cur != "/":
                    cur = os.path.dirname(cur)
                    if fnmatch.fnmatchcase(cur, pv):
                        return True
        return False

    if pat.endswith(("-", "_")):
        for tv in t_variants:
            for pv in p_variants:
                if tv.startswith(pv):
                    return True
        return False

    for tv in t_variants:
        for pv in p_variants:
            if pv == "/":
                if tv == "/":
                    return True
            elif tv == pv or tv.startswith(pv + "/"):
                return True
    return False


def _is_path_or_repo_protected(target: Path, ctx: ScanContext) -> bool:
    if is_protected(
        target,
        home=ctx.home,
        state_dir=ctx.state_dir,
        machine_config_path=getattr(ctx, "machine_config_path", None),
        extra_protected=(),
        roots=ctx.roots,
    ):
        return True

    entries = list(getattr(ctx.machine, "protected", ()))
    entries.extend(getattr(ctx.machine, "protected_prefixes", ()))
    return any(_matches_protected_entry(target, entry) for entry in entries)


def _exact_protected_paths(ctx: ScanContext) -> tuple[Path, ...]:
    exact: list[Path] = []
    for entry in getattr(ctx.machine, "protected", ()):
        s = os.fspath(entry).strip()
        if s and Path(s).is_absolute() and not _has_glob(s) and not s.endswith(("-", "_")):
            exact.append(Path(s))
    return tuple(exact)


def _discover_git_dirs(ctx: ScanContext) -> list[Path]:
    """Walk scan roots read-only without following symlinks to locate git directories."""
    discovered: list[Path] = []
    seen_real: set[str] = set()
    extra_exact = _exact_protected_paths(ctx)
    mc_path = getattr(ctx, "machine_config_path", None)

    for root in ctx.roots:
        if not os.path.lexists(root):
            continue
        if root.is_symlink():
            if is_symlink_escaping(root, ctx.roots):
                continue
            continue
        if not root.is_dir():
            continue

        stack: list[Path] = [root]
        while stack:
            current = stack.pop()
            if _is_path_or_repo_protected(current, ctx):
                continue
            if not can_descend(
                current,
                home=ctx.home,
                state_dir=ctx.state_dir,
                machine_config_path=mc_path,
                extra_protected=extra_exact,
                roots=ctx.roots,
            ):
                continue

            git_marker = current / ".git"
            if os.path.lexists(git_marker) and not git_marker.is_symlink():
                real_key = os.path.normpath(os.path.realpath(os.fspath(current)))
                if real_key not in seen_real:
                    seen_real.add(real_key)
                    discovered.append(current)
                continue

            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                ctx.warnings.append(f"cannot scan directory {current}: {exc}")
                continue

            for entry in entries:
                if entry.name == ".git" or entry.name in UNCONDITIONAL_REBUILDABLE_DIRS:
                    continue
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                sub = Path(entry.path)
                if _is_path_or_repo_protected(sub, ctx):
                    continue
                stack.append(sub)

    discovered.sort(key=lambda p: os.fspath(p))
    return discovered


def _load_optional_repo_config(
    repo_dir: Path,
    warnings: list[str],
) -> RepoConfig | None:
    cfg_path = repo_dir / ".sweepsmith.toml"
    if not os.path.lexists(cfg_path):
        return None
    return load_repo_config(cfg_path, repo_root=repo_dir, warnings=warnings)


def _short_branch_name(branch_ref: str | None) -> str | None:
    if not branch_ref:
        return None
    prefix = "refs/heads/"
    if branch_ref.startswith(prefix):
        return branch_ref[len(prefix) :]
    return branch_ref


def _preferred_upstream_ref(
    branch_ref: str | None,
    refs_state: RepoRefsState,
) -> str | None:
    if not branch_ref:
        return None
    for br in refs_state.local_branches:
        if br.refname == branch_ref and br.upstream:
            return f"refs/remotes/{br.upstream}"
    return None


def _is_kept_by_repo_config(
    display_wt: Path,
    display_repo: Path,
    wt_cfg: RepoConfig | None,
    main_cfg: RepoConfig | None,
) -> bool:
    for cfg, base in ((wt_cfg, display_wt), (main_cfg, display_repo)):
        if cfg is None or not cfg.keep:
            continue
        try:
            rel = display_wt.relative_to(base).as_posix()
        except ValueError:
            rel = display_wt.name
        if rel == ".":
            rel = display_wt.name
        if any(matches_repo_glob(rel, pat) for pat in cfg.keep):
            return True
    return False


def _evaluate_worktree(
    *,
    wt: RawWorktree,
    display_wt: Path,
    main_wt_path: Path,
    display_repo: Path,
    refs_state: RepoRefsState,
    main_repo_cfg: RepoConfig | None,
    ctx: ScanContext,
) -> GitItem:
    wt_path_str = os.fspath(display_wt)
    repo_str = os.fspath(display_repo)
    branch_short = _short_branch_name(wt.branch_ref)
    item_id = make_item_id("git", "worktree", wt_path_str)

    if wt.prunable:
        flags = compute_worktree_flags(prunable=True)
        owner = main_repo_cfg.owner if main_repo_cfg is not None else None
        reason_detail = wt.prunable_reason or "missing directory"
        return GitItem(
            id=item_id,
            provider="git",
            kind="worktree",
            category="worktrees",
            path=wt_path_str,
            size_bytes=0,
            age_days=0.0,
            owner=owner,
            cls=Cls.REGENERABLE,
            verdict=Verdict.KEEP,
            reason=f"prunable ({reason_detail})",
            action=ActionSpec(ActionKind.REPORT),
            undo="run git worktree prune",
            repo=repo_str,
            branch=branch_short,
            flags=flags,
            prunable=True,
        )

    wt_repo_cfg = _load_optional_repo_config(display_wt, ctx.warnings)
    effective_cfg = wt_repo_cfg if wt_repo_cfg is not None else main_repo_cfg
    owner = (
        (wt_repo_cfg.owner if wt_repo_cfg is not None else None)
        or (main_repo_cfg.owner if main_repo_cfg is not None else None)
    )

    # A worktree is a unit of its own: a process standing in the folder that holds the
    # worktrees (or in the main repository around them) does not use this one.
    inuse_status = ctx.inuse.check(display_wt, scope=display_wt)
    status_res = inspect_worktree_status(
        wt.path,
        ctx.rules,  # type: ignore[arg-type]
        effective_cfg,
        ctx.runner,
        display_wt_path=display_wt,
    )
    size_bytes, size_err = measure_dir_bytes(wt.path, ctx.runner)
    newest_mtime, mtime_err = measure_worktree_mtime(wt.path)

    if newest_mtime is not None:
        age_seconds = max(0.0, ctx.now - newest_mtime)
        age_days = age_seconds / 86400.0
        age_hours = age_seconds / 3600.0
        recent = age_hours < RECENT_AGE_HOURS
    else:
        age_days = 0.0
        age_hours = 0.0
        recent = False

    safe_size = 0 if size_bytes is None else max(0, int(size_bytes))
    locked = wt.locked
    in_use = bool(inuse_status.in_use)

    pushed_val: bool | None = None
    pushed_err: str | None = None
    merged_val: bool | None = None
    merged_err: str | None = None

    if refs_state.unsure_reason is None:
        pref_remote = _preferred_upstream_ref(wt.branch_ref, refs_state)
        pushed_val, pushed_err = is_commit_pushed(
            main_wt_path,
            wt.head_sha,
            refs_state,
            ctx.runner,
            preferred_remote_ref=pref_remote,
        )
        merged_val, merged_err = is_commit_merged(
            main_wt_path,
            wt.branch_ref or wt.head_sha,
            refs_state,
            ctx.runner,
        )

    pushed = pushed_val is True
    unpushed = pushed_val is False
    merged = merged_val is True
    dirty = bool(status_res.has_dirty or status_res.has_untracked)
    clean = status_res.unsure_reason is None and not dirty
    ignored_authored = bool(status_res.ignored_blockers)

    flags = compute_worktree_flags(
        merged=merged,
        pushed=pushed,
        clean=clean,
        dirty=dirty,
        unpushed=unpushed,
        ignored_authored=ignored_authored,
        locked=locked,
        in_use=in_use,
        recent=recent,
        prunable=False,
    )

    undo_hint = (
        f"git -C {repo_str} worktree add {wt_path_str} {branch_short}"
        if branch_short
        else f"git -C {repo_str} worktree add --detach {wt_path_str} {wt.head_sha or 'HEAD'}"
    )

    unsure_reason = (
        refs_state.unsure_reason
        or (inuse_status.reason if inuse_status.unsure else None)
        or status_res.unsure_reason
        or pushed_err
        or merged_err
        or size_err
        or mtime_err
    )

    if unsure_reason is not None:
        reason = unsure_reason if unsure_reason.startswith("unsure: ") else f"unsure: {unsure_reason}"
        return GitItem(
            id=item_id,
            provider="git",
            kind="worktree",
            category="worktrees",
            path=wt_path_str,
            size_bytes=safe_size,
            age_days=age_days,
            owner=owner,
            cls=Cls.UNKNOWN,
            verdict=Verdict.KEEP,
            reason=reason,
            action=ActionSpec(ActionKind.REPORT),
            undo=undo_hint,
            repo=repo_str,
            branch=branch_short,
            trash_first=status_res.trash_first,
            ignored_blockers=status_res.ignored_blockers,
            flags=flags,
            merged=merged,
            pushed=pushed,
            clean=clean,
            dirty=dirty,
            unpushed=unpushed,
            ignored_authored=ignored_authored,
            locked=locked,
            in_use=in_use,
            recent=recent,
            prunable=False,
        )

    if (
        status_res.has_dirty
        or status_res.has_untracked
        or unpushed
        or not merged
        or ignored_authored
    ):
        parts: list[str] = []
        if status_res.has_dirty:
            parts.append("dirty")
        if status_res.has_untracked:
            parts.append("untracked")
        if unpushed:
            parts.append("unpushed")
        if not merged:
            parts.append("unmerged")
        if ignored_authored:
            preview = ", ".join(status_res.blocker_labels[:3])
            parts.append(f"ignored authored files: {preview}")
        return GitItem(
            id=item_id,
            provider="git",
            kind="worktree",
            category="worktrees",
            path=wt_path_str,
            size_bytes=safe_size,
            age_days=age_days,
            owner=owner,
            cls=Cls.AUTHORED,
            verdict=Verdict.KEEP,
            reason="; ".join(parts),
            action=ActionSpec(ActionKind.REPORT),
            undo=undo_hint,
            repo=repo_str,
            branch=branch_short,
            trash_first=status_res.trash_first,
            ignored_blockers=status_res.ignored_blockers,
            flags=flags,
            merged=merged,
            pushed=pushed,
            clean=clean,
            dirty=dirty,
            unpushed=unpushed,
            ignored_authored=ignored_authored,
            locked=locked,
            in_use=in_use,
            recent=recent,
            prunable=False,
        )

    if locked:
        reason = f"locked ({wt.locked_reason})" if wt.locked_reason else "locked"
        return GitItem(
            id=item_id,
            provider="git",
            kind="worktree",
            category="worktrees",
            path=wt_path_str,
            size_bytes=safe_size,
            age_days=age_days,
            owner=owner,
            cls=Cls.REGENERABLE,
            verdict=Verdict.KEEP,
            reason=reason,
            action=ActionSpec(ActionKind.REPORT),
            undo=undo_hint,
            repo=repo_str,
            branch=branch_short,
            trash_first=status_res.trash_first,
            ignored_blockers=status_res.ignored_blockers,
            flags=flags,
            merged=merged,
            pushed=pushed,
            clean=clean,
            dirty=dirty,
            unpushed=unpushed,
            ignored_authored=ignored_authored,
            locked=locked,
            in_use=in_use,
            recent=recent,
            prunable=False,
        )

    if in_use:
        return GitItem(
            id=item_id,
            provider="git",
            kind="worktree",
            category="worktrees",
            path=wt_path_str,
            size_bytes=safe_size,
            age_days=age_days,
            owner=owner,
            cls=Cls.REGENERABLE,
            verdict=Verdict.KEEP,
            reason="in-use (open file handles)",
            action=ActionSpec(ActionKind.REPORT),
            undo=undo_hint,
            repo=repo_str,
            branch=branch_short,
            trash_first=status_res.trash_first,
            ignored_blockers=status_res.ignored_blockers,
            flags=flags,
            merged=merged,
            pushed=pushed,
            clean=clean,
            dirty=dirty,
            unpushed=unpushed,
            ignored_authored=ignored_authored,
            locked=locked,
            in_use=in_use,
            recent=recent,
            prunable=False,
        )

    if recent:
        return GitItem(
            id=item_id,
            provider="git",
            kind="worktree",
            category="worktrees",
            path=wt_path_str,
            size_bytes=safe_size,
            age_days=age_days,
            owner=owner,
            cls=Cls.REGENERABLE,
            verdict=Verdict.KEEP,
            reason=f"recent ({age_hours:.1f}h < 24h)",
            action=ActionSpec(ActionKind.REPORT),
            undo=undo_hint,
            repo=repo_str,
            branch=branch_short,
            trash_first=status_res.trash_first,
            ignored_blockers=status_res.ignored_blockers,
            flags=flags,
            merged=merged,
            pushed=pushed,
            clean=clean,
            dirty=dirty,
            unpushed=unpushed,
            ignored_authored=ignored_authored,
            locked=locked,
            in_use=in_use,
            recent=recent,
            prunable=False,
        )

    if _is_kept_by_repo_config(display_wt, display_repo, wt_repo_cfg, main_repo_cfg):
        return GitItem(
            id=item_id,
            provider="git",
            kind="worktree",
            category="worktrees",
            path=wt_path_str,
            size_bytes=safe_size,
            age_days=age_days,
            owner=owner,
            cls=Cls.AUTHORED,
            verdict=Verdict.KEEP,
            reason="kept by .sweepsmith.toml",
            action=ActionSpec(ActionKind.REPORT),
            undo=undo_hint,
            repo=repo_str,
            branch=branch_short,
            trash_first=status_res.trash_first,
            ignored_blockers=status_res.ignored_blockers,
            flags=flags,
            merged=merged,
            pushed=pushed,
            clean=clean,
            dirty=dirty,
            unpushed=unpushed,
            ignored_authored=ignored_authored,
            locked=locked,
            in_use=in_use,
            recent=recent,
            prunable=False,
        )

    if status_res.trash_first:
        candidate_reason = (
            "merged, pushed, clean, >=24h; move trash_first then worktree to Trash, then git worktree prune"
        )
    else:
        candidate_reason = "merged, pushed, clean, >=24h; move to Trash, then git worktree prune"

    return GitItem(
        id=item_id,
        provider="git",
        kind="worktree",
        category="worktrees",
        path=wt_path_str,
        size_bytes=safe_size,
        age_days=age_days,
        owner=owner,
        cls=Cls.REGENERABLE,
        verdict=Verdict.CANDIDATE,
        reason=candidate_reason,
        action=GitActionSpec(kind=TO_TRASH_KIND),
        undo=undo_hint,
        repo=repo_str,
        branch=branch_short,
        trash_first=status_res.trash_first,
        ignored_blockers=status_res.ignored_blockers,
        flags=flags,
        merged=merged,
        pushed=pushed,
        clean=clean,
        dirty=dirty,
        unpushed=unpushed,
        ignored_authored=ignored_authored,
        locked=locked,
        in_use=in_use,
        recent=recent,
        prunable=False,
    )


def _evaluate_branch(
    *,
    br: BranchRefInfo,
    main_wt_path: Path,
    display_repo: Path,
    refs_state: RepoRefsState,
    owner: str | None,
    ctx: ScanContext,
) -> GitItem:
    repo_str = os.fspath(display_repo)
    branch_path = f"{repo_str}/refs/heads/{br.short_name}"
    item_id = make_item_id("git", "branch", branch_path)
    age_days = max(0.0, (ctx.now - br.committer_ts) / 86400.0) if br.committer_ts > 0 else 0.0

    pushed_val: bool | None = None
    pushed_err: str | None = None
    merged_val: bool | None = None
    merged_err: str | None = None

    if refs_state.unsure_reason is None:
        pref = f"refs/remotes/{br.upstream}" if br.upstream else None
        pushed_val, pushed_err = is_commit_pushed(
            main_wt_path,
            br.sha,
            refs_state,
            ctx.runner,
            preferred_remote_ref=pref,
        )
        merged_val, merged_err = is_commit_merged(
            main_wt_path,
            br.refname,
            refs_state,
            ctx.runner,
        )

    pushed = pushed_val is True
    unpushed = pushed_val is False
    merged = merged_val is True
    flags = compute_worktree_flags(merged=merged, pushed=pushed, unpushed=unpushed)

    err = refs_state.unsure_reason or pushed_err or merged_err
    if err is not None:
        cls = Cls.UNKNOWN
        reason = err if err.startswith("unsure: ") else f"unsure: {err}"
    elif unpushed:
        cls = Cls.AUTHORED
        reason = "report only (branch unpushed)"
    elif not merged:
        cls = Cls.AUTHORED
        reason = "report only (branch pushed, unmerged)"
    else:
        cls = Cls.REGENERABLE
        reason = "report only (branch merged into default remote)"

    return GitItem(
        id=item_id,
        provider="git",
        kind="branch",
        category="worktrees",
        path=branch_path,
        size_bytes=0,
        age_days=age_days,
        owner=owner,
        cls=cls,
        verdict=Verdict.KEEP,
        reason=reason,
        action=ActionSpec(ActionKind.REPORT),
        undo="",
        repo=repo_str,
        branch=br.short_name,
        flags=flags,
        merged=merged,
        pushed=pushed,
        unpushed=unpushed,
    )


def _git_workers(ctx: ScanContext, count: int) -> int:
    """Bounded worker count for per-repository git calls: min(8, cpu), 1 when serial."""
    if getattr(ctx, "serial", False) or not dataclasses.is_dataclass(ctx):
        return 1
    return max(1, min(8, os.cpu_count() or 1, count))


def _map_ordered(func: Callable[[Any], Any], values: Sequence[Any], workers: int) -> list[Any]:
    """Apply func to every value, in a bounded pool, returning results in input order."""
    if workers <= 1 or len(values) <= 1:
        return [func(v) for v in values]
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="sweepsmith-git") as pool:
        return list(pool.map(func, values))


class GitProvider:
    """Read-only git scanner classifying worktrees and reporting local branches."""

    def __init__(self, *, real_mode: bool = False) -> None:
        self.real_mode = real_mode

    def _unsure_worktree_item(self, candidate_dir: Path, wt_res: Any, ctx: ScanContext) -> Item:
        display_cand = map_display_path(candidate_dir, ctx.roots)
        err = wt_res.reason or "git worktree list failed"
        reason = err if err.startswith("unsure: ") else f"unsure: {err}"
        size_bytes: int | None = 0
        exclude = getattr(ctx, "exclude", None)
        # A main repository has a `.git` folder. It can hold worktrees that are items of their own,
        # so its size would count them twice; a linked or orphaned worktree only has a `.git` file.
        is_main = (candidate_dir / ".git").is_dir()
        if not is_main and not (exclude and exclude.matches(display_cand)):
            size_bytes, size_err = measure_dir_bytes(candidate_dir, ctx.runner)
            if size_err is not None:
                reason = f"{reason}; size unknown: {size_err}"
        return GitItem(
            id=make_item_id("git", "worktree", os.fspath(display_cand)),
            provider="git",
            kind="worktree",
            category="worktrees",
            path=os.fspath(display_cand),
            size_bytes=size_bytes or 0,
            age_days=0.0,
            owner=None,
            cls=Cls.UNKNOWN,
            verdict=Verdict.KEEP,
            reason=reason,
            action=ActionSpec(ActionKind.REPORT),
            undo="",
            repo=os.fspath(display_cand),
        )

    def _scan_repo(
        self, job: tuple[Any, list[Any]], ctx: ScanContext
    ) -> tuple[list[Item], list[str]]:
        """Evaluate one repository with private warnings; safe to run in a worker."""
        main_wt, raw_worktrees = job
        local_ctx = dataclasses.replace(ctx, warnings=[]) if dataclasses.is_dataclass(ctx) else ctx
        display_repo = map_display_path(main_wt.path, ctx.roots)
        items: list[Item] = []

        main_repo_cfg = _load_optional_repo_config(display_repo, local_ctx.warnings)
        owner = main_repo_cfg.owner if main_repo_cfg is not None else None
        refs_state = inspect_repo_refs(
            main_wt.path,
            ctx.runner,
            real_mode=self.real_mode,
        )

        # Main worktree (raw_worktrees[0]) is never listed; evaluate linked worktrees only.
        for wt in raw_worktrees[1:]:
            display_wt = map_display_path(wt.path, ctx.roots)
            if _is_path_or_repo_protected(display_wt, ctx):
                continue
            items.append(
                _evaluate_worktree(
                    wt=wt,
                    display_wt=display_wt,
                    main_wt_path=main_wt.path,
                    display_repo=display_repo,
                    refs_state=refs_state,
                    main_repo_cfg=main_repo_cfg,
                    ctx=local_ctx,
                )
            )

        for br in refs_state.local_branches:
            items.append(
                _evaluate_branch(
                    br=br,
                    main_wt_path=main_wt.path,
                    display_repo=display_repo,
                    refs_state=refs_state,
                    owner=owner,
                    ctx=local_ctx,
                )
            )
        return items, ([] if local_ctx is ctx else local_ctx.warnings)

    def _scan_slot(
        self, slot: tuple[str, Any], ctx: ScanContext
    ) -> tuple[list[Item], list[str]]:
        """Evaluate one repository, or size one directory whose worktree list failed."""
        kind, payload = slot
        if kind == "repo":
            return self._scan_repo(payload, ctx)
        candidate_dir, wt_res = payload
        return [self._unsure_worktree_item(candidate_dir, wt_res, ctx)], []

    def scan(self, ctx: ScanContext) -> Iterable[Item]:
        discovered = _discover_git_dirs(ctx)
        workers = _git_workers(ctx, len(discovered))

        # The in-use snapshot (lsof/ps) is taken once and shared; start it now so it
        # overlaps with the `git worktree list` calls below instead of following them.
        preload = getattr(ctx.inuse, "preload", None)
        preload_thread: threading.Thread | None = None
        if callable(preload) and workers > 1:
            preload_thread = threading.Thread(target=preload, name="sweepsmith-inuse")
            preload_thread.start()

        # Stage 1: one `git worktree list` per discovered directory (bounded pool).
        listings = _map_ordered(
            lambda d: ctx.runner.run(
                ["git", "-C", os.fspath(d), "worktree", "list", "--porcelain"]
            ),
            discovered,
            workers,
        )

        # Stage 2 (sequential, discovery order): de-duplicate repositories.
        seen_repos: set[str] = set()
        slots: list[tuple[str, Any]] = []
        for candidate_dir, wt_res in zip(discovered, listings, strict=True):
            if not wt_res.ok:
                real_cand = os.path.normpath(os.path.realpath(os.fspath(candidate_dir)))
                if real_cand in seen_repos:
                    continue
                seen_repos.add(real_cand)
                if _is_path_or_repo_protected(candidate_dir, ctx):
                    continue
                slots.append(("unsure", (candidate_dir, wt_res)))
                continue

            raw_worktrees = parse_worktree_porcelain(wt_res.stdout)
            if not raw_worktrees:
                continue

            main_wt = raw_worktrees[0]
            main_real = os.path.normpath(os.path.realpath(os.fspath(main_wt.path)))
            if main_real in seen_repos:
                continue
            seen_repos.add(main_real)

            display_repo = map_display_path(main_wt.path, ctx.roots)
            if _is_path_or_repo_protected(display_repo, ctx) or _is_path_or_repo_protected(
                main_wt.path, ctx
            ):
                continue
            slots.append(("repo", (main_wt, raw_worktrees)))

        # Stage 3: evaluate each slot (bounded pool); merge in discovery order.
        slot_results = _map_ordered(
            lambda slot: self._scan_slot(slot, ctx),
            slots,
            _git_workers(ctx, len(slots)),
        )
        items: list[Item] = []
        for slot_items, slot_warnings in slot_results:
            items.extend(slot_items)
            ctx.warnings.extend(slot_warnings)
        if preload_thread is not None:
            preload_thread.join()
        return items


def get_provider() -> GitProvider:
    """Factory used by dynamic provider discovery."""
    return GitProvider()


__all__ = ["GitProvider", "get_provider"]
