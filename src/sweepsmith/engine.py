"""Safety engine: protected paths, thresholds, unsure fail-closed rule, and verdicts."""

from __future__ import annotations

import dataclasses
import fnmatch
import os
from collections import deque
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from time import monotonic as _monotonic

from sweepsmith.activity import (
    check_git_ignored,
    repo_activity,
)
from sweepsmith.config import (
    DEFAULT_HOT_HOURS,
    DEFAULT_IDLE_DAYS,
    DEFAULT_WARM_DAYS,
    RepoConfig,
    default_machine_config_path,
    matches_repo_glob,
)
from sweepsmith.detect import (
    is_path_inside_roots,
    is_symlink_escaping,
    normalize_fs_path,
)
from sweepsmith.exclude import EXCLUDED_REASON
from sweepsmith.model import (
    ActionKind,
    ActionSpec,
    Cls,
    Item,
    ScanContext,
    Verdict,
    make_item_id,
)
from sweepsmith.procstate import worktree_root_of

SYMLINK_OUTSIDE_REASON = "symlink outside root"

# Specific scannable subpaths inside ~/.* or ~/Library that are exempt from blanket protection.
_SCANNABLE_HOME_SUBPATHS: tuple[tuple[str, ...], ...] = (
    (".cache", "uv"),
    (".cache", "pip"),
    (".cache", "homebrew"),
    (".cache", "huggingface", "hub"),
    (".claude", "worktrees"),
    (".local", "share", "pnpm", "store"),
    (".npm", "_cacache"),
    (".gradle", "caches"),
    ("Library", "Caches", "uv"),
    ("Library", "Caches", "npm"),
    ("Library", "Caches", "pip"),
    ("Library", "Caches", "Homebrew"),
    ("Library", "Developer", "Xcode", "DerivedData"),
    ("Library", "pnpm", "store"),
)

_CATEGORY_BY_KIND = {
    "deps": "deps/build",
    "build": "deps/build",
    "caches": "caches",
    "temp": "temp",
    "scratch": "temp",
    "logs": "logs",
    "worktree": "worktrees",
    "branch": "worktrees",
    "container": "docker",
    "image": "docker",
    "volume": "docker",
    "build-cache": "docker",
    "model": "models",
}


def category_for_kind(kind: str) -> str:
    """Map an item kind to its aggregate report category."""
    return _CATEGORY_BY_KIND.get(kind, "other")


def _norm_parts(path: Path | str) -> tuple[str, tuple[str, ...]]:
    norm = normalize_fs_path(path)
    parts = Path(norm).parts
    return norm, parts


def _is_equal_or_under(norm_path: str, norm_prefix: str) -> bool:
    if norm_prefix == "/":
        return norm_path == "/"
    return norm_path == norm_prefix or norm_path.startswith(norm_prefix + "/")


_SENSITIVE_SEGMENTS = frozenset({".git", ".ssh", ".gnupg", ".aws"})

_HOT_WALK_SKIP_DIRS = frozenset(
    {
        ".git",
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
        ".cache",
    }
)


@dataclass(frozen=True)
class WorktreeHotStatus:
    """Result of checking whether a worktree had recent file activity."""

    is_hot: bool
    unsure: bool = False
    reason: str = ""


def resolve_scan_roots(cli_roots: Sequence[str] | None, machine: object) -> tuple[Path, ...]:
    """Resolve scan roots from CLI flags, machine config (roots + worktree_roots), or cwd."""
    if cli_roots:
        return tuple(Path(r) for r in cli_roots)

    configured = (
        *getattr(machine, "roots", ()),
        *getattr(machine, "worktree_roots", ()),
    )
    if configured:
        seen: set[str] = set()
        merged: list[Path] = []
        for root in configured:
            norm = normalize_fs_path(root)
            if norm not in seen:
                seen.add(norm)
                merged.append(Path(root))
        return tuple(merged)

    return (Path.cwd(),)


def _has_sensitive_segment(parts: tuple[str, ...]) -> bool:
    for idx, seg in enumerate(parts):
        if seg in _SENSITIVE_SEGMENTS or seg.startswith(".env"):
            return True
        lower = seg.lower()
        if seg == "Keychains" or ".keychain" in lower:
            return True
        if seg == ".config" and idx + 2 < len(parts) and parts[idx + 2].startswith("credentials"):
            return True
    return False


def _matches_scannable_home_subpath(rel_parts: tuple[str, ...]) -> bool:
    for allowed in _SCANNABLE_HOME_SUBPATHS:
        if len(rel_parts) >= len(allowed) and rel_parts[: len(allowed)] == allowed:
            return True
    return False


def _is_ancestor_of_scannable_home_subpath(rel_parts: tuple[str, ...]) -> bool:
    if not rel_parts:
        return False
    for allowed in _SCANNABLE_HOME_SUBPATHS:
        if len(rel_parts) < len(allowed) and allowed[: len(rel_parts)] == rel_parts:
            return True
    return False


def _explicit_dot_root_norms(norm_home: str, roots: Iterable[Path | str]) -> tuple[str, ...]:
    dot_roots: list[str] = []
    home_path = Path(norm_home)
    for root in roots:
        norm_root = normalize_fs_path(root)
        if norm_root == norm_home or not _is_equal_or_under(norm_root, norm_home):
            continue
        rel_parts = Path(norm_root).relative_to(home_path).parts
        if not rel_parts:
            continue
        top = rel_parts[0]
        if not (top.startswith(".") or top == "Library"):
            continue
        if _has_sensitive_segment(Path(norm_root).parts):
            continue
        dot_roots.append(norm_root)
    return tuple(dot_roots)


def _matches_explicit_dot_root(
    norm_path: str, norm_home: str, roots: Iterable[Path | str]
) -> bool:
    return any(_is_equal_or_under(norm_path, r) for r in _explicit_dot_root_norms(norm_home, roots))


def _is_ancestor_of_explicit_dot_root(
    norm_path: str, norm_home: str, roots: Iterable[Path | str]
) -> bool:
    return any(
        r != norm_path and _is_equal_or_under(r, norm_path)
        for r in _explicit_dot_root_norms(norm_home, roots)
    )


def _is_protected_without_blanket(
    norm_path: str,
    parts: tuple[str, ...],
    *,
    home: Path,
    state_dir: Path,
    machine_config_path: Path | None = None,
    extra_protected: Iterable[Path] = (),
) -> bool:
    if _has_sensitive_segment(parts):
        return True

    norm_state = normalize_fs_path(state_dir)
    if _is_equal_or_under(norm_path, norm_state):
        return True

    norm_home_cfg = normalize_fs_path(home / ".config" / "sweepsmith")
    if _is_equal_or_under(norm_path, norm_home_cfg):
        return True

    mc_path = (
        machine_config_path
        if machine_config_path is not None
        else default_machine_config_path(home)
    )
    if _is_equal_or_under(norm_path, normalize_fs_path(mc_path)):
        return True

    for extra in extra_protected:
        if _is_equal_or_under(norm_path, normalize_fs_path(extra)):
            return True

    return False


def is_protected(
    path: Path | str,
    *,
    home: Path,
    state_dir: Path,
    machine_config_path: Path | None = None,
    extra_protected: Iterable[Path] = (),
    roots: Iterable[Path] = (),
) -> bool:
    """Return True if path is covered by built-in or machine-configured protection."""
    norm_path, parts = _norm_parts(path)
    if _is_protected_without_blanket(
        norm_path,
        parts,
        home=home,
        state_dir=state_dir,
        machine_config_path=machine_config_path,
        extra_protected=extra_protected,
    ):
        return True

    norm_home = normalize_fs_path(home)
    if norm_path != norm_home and _is_equal_or_under(norm_path, norm_home):
        rel = Path(norm_path).relative_to(Path(norm_home))
        rel_parts = rel.parts
        if rel_parts:
            top = rel_parts[0]
            if (
                (top.startswith(".") or top == "Library")
                and not _matches_scannable_home_subpath(rel_parts)
                and not _matches_explicit_dot_root(norm_path, norm_home, roots)
            ):
                return True

    return False


def can_descend(
    dir_path: Path | str,
    *,
    home: Path,
    state_dir: Path,
    machine_config_path: Path | None = None,
    extra_protected: Iterable[Path] = (),
    roots: Iterable[Path] = (),
) -> bool:
    """Return True if the directory walker may descend into dir_path."""
    if not is_protected(
        dir_path,
        home=home,
        state_dir=state_dir,
        machine_config_path=machine_config_path,
        extra_protected=extra_protected,
        roots=roots,
    ):
        return True

    # Allow walking through protected ancestor containers (such as ~/.cache or ~/Library)
    # ONLY when they lead toward an explicitly scannable cache subpath or explicit dot-root
    # and are not matched by sensitive segments, state_dir, sweepsmith config, or extra_protected.
    norm_path, parts = _norm_parts(dir_path)
    if _is_protected_without_blanket(
        norm_path,
        parts,
        home=home,
        state_dir=state_dir,
        machine_config_path=machine_config_path,
        extra_protected=extra_protected,
    ):
        return False

    norm_home = normalize_fs_path(home)
    if norm_path == norm_home:
        return True
    if _is_equal_or_under(norm_path, norm_home):
        rel_parts = Path(norm_path).relative_to(Path(norm_home)).parts
        return _is_ancestor_of_scannable_home_subpath(
            rel_parts
        ) or _is_ancestor_of_explicit_dot_root(norm_path, norm_home, roots)
    return False


def match_report_only(
    path: Path | str,
    patterns: Iterable[str],
    *,
    home: Path,
) -> str | None:
    """Return the first matching machine report_only glob for path (or an ancestor), else None."""
    norm_path = normalize_fs_path(path)
    for raw_pat in patterns:
        pat = raw_pat.strip()
        if not pat:
            continue
        if pat == "~":
            expanded = os.path.normpath(str(home))
        elif pat.startswith("~/"):
            expanded = os.path.normpath(str(home / pat[2:]))
        elif pat.startswith("/"):
            expanded = os.path.normpath(pat)
        else:
            expanded = os.path.normpath(str(home / pat))
        norm_pat = normalize_fs_path(expanded)
        if norm_pat == "/" or fnmatch.fnmatchcase(norm_path, norm_pat):
            return raw_pat
        cur = os.path.dirname(norm_path)
        while cur and cur != "/":
            if fnmatch.fnmatchcase(cur, norm_pat):
                return raw_pat
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
    return None


def find_worktree_dir(
    path: Path,
    *,
    worktree_roots: Iterable[Path] = (),
    roots: Iterable[Path] = (),
) -> Path | None:
    """Return the enclosing worktree directory for an artifact path, or None."""
    norm_path = normalize_fs_path(path)
    path_obj = Path(norm_path)

    best_depth = -1
    best_wt_dir: Path | None = None
    for wt_root in worktree_roots:
        norm_wt_root = normalize_fs_path(wt_root)
        if norm_path == norm_wt_root or not _is_equal_or_under(norm_path, norm_wt_root):
            continue
        rel_parts = path_obj.relative_to(Path(norm_wt_root)).parts
        if len(rel_parts) >= 2 and len(Path(norm_wt_root).parts) > best_depth:
            best_depth = len(Path(norm_wt_root).parts)
            best_wt_dir = Path(norm_wt_root) / rel_parts[0]
    if best_wt_dir is not None:
        return best_wt_dir

    norm_roots = [normalize_fs_path(r) for r in roots]
    cur = path.parent
    while True:
        norm_cur = normalize_fs_path(cur)
        if norm_roots and not any(_is_equal_or_under(norm_cur, nr) for nr in norm_roots):
            break
        git_marker = cur / ".git"
        try:
            if (
                os.path.lexists(git_marker)
                and not git_marker.is_symlink()
                and git_marker.is_file()
            ):
                with open(git_marker, "rb") as fh:
                    head = fh.read(64)
                if head.startswith(b"gitdir:") and norm_path != norm_cur and _is_equal_or_under(
                    norm_path, norm_cur
                ):
                    return cur
        except OSError:
            pass
        if not norm_roots:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent

    wt_layout = worktree_root_of(norm_path)
    if wt_layout is not None:
        norm_wt = normalize_fs_path(wt_layout)
        if norm_path.startswith(norm_wt + "/") and (
            not norm_roots or any(_is_equal_or_under(norm_wt, nr) for nr in norm_roots)
        ):
            return Path(norm_wt)

    return None


def check_worktree_hot(
    wt_dir: Path,
    *,
    now: float,
    hot_hours: float,
    max_entries: int = 5000,
    max_depth: int = 8,
) -> WorktreeHotStatus:
    """Return hot status if any file inside wt_dir was modified within hot_hours."""
    if hot_hours <= 0:
        return WorktreeHotStatus(is_hot=False)

    cutoff = now - (hot_hours * 3600.0)
    queue: deque[tuple[Path, int]] = deque([(wt_dir, 0)])
    seen_entries = 0

    while queue:
        cur_dir, depth = queue.popleft()
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    seen_entries += 1
                    if seen_entries > max_entries:
                        return WorktreeHotStatus(is_hot=False)
                    try:
                        is_link = entry.is_symlink()
                        is_dir = not is_link and entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    if is_dir:
                        if entry.name in _HOT_WALK_SKIP_DIRS:
                            continue
                        if depth < max_depth:
                            queue.append((Path(entry.path), depth + 1))
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if st.st_mtime > cutoff:
                        return WorktreeHotStatus(is_hot=True)
        except OSError as exc:
            return WorktreeHotStatus(
                is_hot=False,
                unsure=True,
                reason=f"cannot inspect worktree {cur_dir}: {exc}",
            )

    return WorktreeHotStatus(is_hot=False)


def _get_worktree_hot_status(
    wt_dir: Path,
    *,
    ctx: ScanContext,
    hot_hours: float,
) -> WorktreeHotStatus:
    cache = getattr(ctx, "_worktree_hot_cache", None)
    cache_key = f"{normalize_fs_path(wt_dir)}:{hot_hours}"
    if isinstance(cache, dict) and cache_key in cache:
        return cache[cache_key]
    status = check_worktree_hot(wt_dir, now=ctx.now, hot_hours=hot_hours)
    if isinstance(cache, dict):
        cache[cache_key] = status
    return status


def evaluate_fs_candidate(
    *,
    path: Path,
    kind: str,
    rule_id: str | None,
    cls: Cls,
    action: ActionSpec,
    undo: str,
    prove: tuple[str, ...],
    min_age_days: float,
    min_size_mb: float,
    size_bytes: int | None,
    size_unsure_reason: str | None,
    item_mtime: float,
    marker_mtimes: tuple[float, ...],
    owner: str | None,
    ctx: ScanContext,
    repo_config: RepoConfig | None = None,
    repo_rel_path: str | None = None,
    is_symlink_entry: bool | None = None,
    markers_ok: bool = True,
    tier: str | None = None,
    force_keep_reason: str | None = None,
    report_candidate: bool = False,
    candidate_reason: str = "stale and unused",
) -> Item:
    """Apply safety proofs, unsure fail-closed checks, repo keeps, and thresholds."""
    path_str = os.fspath(path)
    item_id = make_item_id("fs", kind, path_str)
    category = category_for_kind(kind)
    report_action = ActionSpec(ActionKind.REPORT)

    all_mtimes = (item_mtime, *marker_mtimes)
    newest_mtime = max(all_mtimes) if all_mtimes else ctx.now
    age_days = max(0.0, (ctx.now - newest_mtime) / 86400.0)
    safe_size = 0 if size_bytes is None else max(0, int(size_bytes))
    activity_days: float | None = None

    def make_keep(
        reason: str,
        *,
        final_cls: Cls = cls,
        final_action: ActionSpec = report_action,
        final_size: int = safe_size,
    ) -> Item:
        return Item(
            id=item_id,
            provider="fs",
            kind=kind,
            path=path_str,
            size_bytes=final_size,
            age_days=age_days,
            owner=owner,
            cls=final_cls,
            verdict=Verdict.KEEP,
            reason=reason,
            action=final_action,
            undo=undo,
            rule_id=rule_id,
            category=category,
            tier=tier,
            activity_days=activity_days,
        )

    if force_keep_reason is not None:
        return make_keep(force_keep_reason)

    extra_protected = getattr(ctx.machine, "protected", ())
    mc_path = getattr(ctx, "machine_config_path", None)
    if is_protected(
        path,
        home=ctx.home,
        state_dir=ctx.state_dir,
        machine_config_path=mc_path,
        extra_protected=extra_protected,
        roots=ctx.roots,
    ):
        return make_keep("protected path")

    symlink_flag = path.is_symlink() if is_symlink_entry is None else is_symlink_entry
    if "not_symlink" in prove and symlink_flag:
        if is_symlink_escaping(path, ctx.roots):
            return make_keep(SYMLINK_OUTSIDE_REASON, final_cls=Cls.FOREIGN)
        return make_keep("symlink", final_cls=Cls.UNKNOWN)

    if "inside_root" in prove and not is_path_inside_roots(path, ctx.roots):
        return make_keep("outside allowed root")

    if "marker_present" in prove and not markers_ok:
        return make_keep("missing marker", final_cls=Cls.UNKNOWN)

    if "not_open" in prove:
        status = ctx.inuse.check(path)
        if status.unsure:
            return make_keep(f"unsure: {status.reason}")
        if status.in_use:
            return make_keep(f"in use: {status.reason}" if status.reason else "in use")

    if size_unsure_reason is not None or size_bytes is None:
        reason = size_unsure_reason or "size unknown"
        if not reason.startswith("unsure: "):
            reason = f"unsure: {reason}"
        return make_keep(reason, final_size=0)

    if (
        repo_config is not None
        and repo_rel_path is not None
        and any(matches_repo_glob(repo_rel_path, pat) for pat in repo_config.keep)
    ):
        return make_keep("kept by .sweepsmith.toml")

    wt_dir = find_worktree_dir(
        path,
        worktree_roots=getattr(ctx.machine, "worktree_roots", ()),
        roots=ctx.roots,
    )
    if wt_dir is not None:
        if "not_open" in prove and hasattr(ctx.inuse, "check_cwd"):
            wt_inuse = ctx.inuse.check_cwd(wt_dir)
            if wt_inuse.unsure:
                return make_keep(f"unsure: {wt_inuse.reason}")
            if wt_inuse.in_use:
                return make_keep(
                    f"in use: {wt_inuse.reason}" if wt_inuse.reason else "in use"
                )
        hot_hours = float(getattr(ctx.machine, "hot_hours", DEFAULT_HOT_HOURS))
        if hot_hours > 0:
            hot_status = _get_worktree_hot_status(wt_dir, ctx=ctx, hot_hours=hot_hours)
            if hot_status.unsure:
                return make_keep(f"unsure: {hot_status.reason}")
            if hot_status.is_hot:
                return make_keep("lane hot")

    if "git_ignored" in prove:
        ig = check_git_ignored(path, ctx)
        if ig.ignored is None:
            reason = ig.unsure_reason or "git check-ignore failed"
            if not reason.startswith("unsure: "):
                reason = f"unsure: {reason}"
            return make_keep(reason)
        if not ig.ignored:
            return make_keep("not git-ignored")

    if tier is not None:
        act = repo_activity(path, ctx)
        activity_days = act.days
        if activity_days is None:
            return make_keep("unsure: activity unknown")

        hot_hours = float(getattr(ctx.machine, "hot_hours", DEFAULT_HOT_HOURS))
        warm_days = float(getattr(ctx.machine, "warm_days", DEFAULT_WARM_DAYS))
        idle_days = float(getattr(ctx.machine, "idle_days", DEFAULT_IDLE_DAYS))
        activity_hours = activity_days * 24.0

        if hot_hours > 0 and activity_hours <= hot_hours:
            return make_keep(
                f"hot ({activity_hours:.1f}h <= {hot_hours:g}h, tier {tier})"
            )
        if activity_days < idle_days:
            if tier == "deps-build":
                return make_keep(
                    f"active ({activity_days:.1f}d < {idle_days:g}d, tier {tier})"
                )
            if activity_days < warm_days:
                if tier == "build-other-config":
                    return make_keep(
                        f"active ({activity_days:.1f}d < {warm_days:g}d, tier {tier})"
                    )
                if tier != "cache":
                    return make_keep(f"unsure: unknown tier {tier!r}")
            elif tier not in ("cache", "build-other-config"):
                return make_keep(f"unsure: unknown tier {tier!r}")
        elif tier not in ("cache", "build-other-config", "deps-build"):
            return make_keep(f"unsure: unknown tier {tier!r}")

    if age_days < min_age_days:
        return make_keep(f"recent ({age_days:.1f}d < {min_age_days:g}d)")

    min_bytes = int(min_size_mb * 1024 * 1024)
    if safe_size < min_bytes:
        return make_keep(f"below size threshold ({safe_size} < {min_bytes} bytes)")

    if cls in (Cls.FOREIGN, Cls.UNKNOWN):
        return make_keep(f"{cls} item is report only")

    if action.kind == ActionKind.REPORT and not report_candidate:
        return make_keep("report only")

    matched_report_only = match_report_only(
        path,
        getattr(ctx.machine, "report_only", ()),
        home=ctx.home,
    )
    if matched_report_only is not None:
        return make_keep(f"report only: {matched_report_only}")

    return Item(
        id=item_id,
        provider="fs",
        kind=kind,
        path=path_str,
        size_bytes=safe_size,
        age_days=age_days,
        owner=owner,
        cls=cls,
        verdict=Verdict.CANDIDATE,
        reason=candidate_reason,
        action=action,
        undo=undo,
        rule_id=rule_id,
        category=category,
        tier=tier,
        activity_days=activity_days,
    )


def _provider_name(provider: object) -> str:
    explicit = getattr(provider, "name", None)
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    mod = getattr(type(provider), "__module__", "")
    if mod.startswith("sweepsmith.providers."):
        return mod.rsplit(".", 1)[-1]
    cls_name = type(provider).__name__
    if cls_name.endswith("Provider") and len(cls_name) > len("Provider"):
        cls_name = cls_name[: -len("Provider")]
    return cls_name.lower()


def _excluded_keep(item: Item) -> Item:
    """Return a KEEP copy of an item that sits under an excluded path."""
    return dataclasses.replace(
        item,
        verdict=Verdict.KEEP,
        reason=EXCLUDED_REASON,
        action=ActionSpec(ActionKind.REPORT),
        undo="",
    )


@dataclasses.dataclass
class _ProviderRun:
    name: str
    items: list[Item]
    warnings: list[str]
    not_scanned: list[str]
    elapsed: float
    skipped: bool = False


def _run_provider(provider: object, ctx: ScanContext, *, shared: bool) -> _ProviderRun:
    """Run one provider. With shared=False it gets private warnings/not_scanned lists."""
    prov_name = _provider_name(provider)
    deadline = getattr(ctx, "deadline", None)
    if deadline is not None and prov_name != "fs" and _monotonic() >= deadline:
        return _ProviderRun(
            prov_name,
            [],
            [f"budget exceeded; skipped provider: {prov_name}"],
            [],
            0.0,
            skipped=True,
        )
    run_ctx = ctx if shared else dataclasses.replace(ctx, warnings=[], not_scanned=[])
    started = _monotonic()
    try:
        provider_items = list(provider.scan(run_ctx))  # type: ignore[attr-defined]
        errors: list[str] = []
    except Exception as exc:  # noqa: BLE001 - one failing provider must not stop the scan
        # Class name only: the message can hold paths.
        errors = [f"provider_error: {prov_name}: {type(exc).__name__}"]
        provider_items = []
    elapsed = max(0.0, _monotonic() - started)
    if shared:
        ctx.warnings.extend(errors)
        return _ProviderRun(prov_name, provider_items, [], [], elapsed)
    return _ProviderRun(
        prov_name,
        provider_items,
        [*run_ctx.warnings, *errors],
        list(run_ctx.not_scanned),
        elapsed,
    )


def scan_all(
    ctx: ScanContext,
    providers: Sequence[object] | None = None,
) -> list[Item]:
    """Run all providers and enforce final protected-path filtering.

    Providers run concurrently (one thread each) unless ``ctx.serial`` is set, the
    context is not a dataclass, or there is only one provider. Every provider gets
    private warning and not-scanned lists; the results are merged in the original
    provider order, so the report does not depend on thread timing.
    """
    if providers is None:
        from sweepsmith.providers import discover_providers

        active_providers = discover_providers()
    else:
        active_providers = list(providers)

    extra_protected = getattr(ctx.machine, "protected", ())
    mc_path = getattr(ctx, "machine_config_path", None)
    timings = getattr(ctx, "timings", None)
    exclude = getattr(ctx, "exclude", None)

    concurrent = (
        len(active_providers) > 1
        and not getattr(ctx, "serial", False)
        and dataclasses.is_dataclass(ctx)
        and not isinstance(ctx, type)
    )
    runs: list[_ProviderRun]
    if concurrent:
        with ThreadPoolExecutor(
            max_workers=len(active_providers), thread_name_prefix="sweepsmith-provider"
        ) as pool:
            futures = [
                pool.submit(_run_provider, provider, ctx, shared=False)
                for provider in active_providers
            ]
            runs = [f.result() for f in futures]
    else:
        runs = [_run_provider(provider, ctx, shared=True) for provider in active_providers]

    results: list[Item] = []
    for run in runs:
        ctx.warnings.extend(run.warnings)
        if run.not_scanned and ctx.not_scanned is not None:
            ctx.not_scanned.extend(run.not_scanned)
        if isinstance(timings, dict):
            timings[run.name] = run.elapsed

        for item in run.items:
            if is_protected(
                item.path,
                home=ctx.home,
                state_dir=ctx.state_dir,
                machine_config_path=mc_path,
                extra_protected=extra_protected,
                roots=ctx.roots,
            ):
                continue
            if exclude and item.reason != EXCLUDED_REASON and exclude.matches(item.path):
                item = _excluded_keep(item)
            results.append(item)

    timeout_warning = getattr(getattr(ctx, "inuse", None), "timeout_warning", "")
    if timeout_warning:
        ctx.warnings.append(timeout_warning)

    results.sort(key=lambda it: (it.provider, it.path, it.id))
    return results


__all__ = [
    "SYMLINK_OUTSIDE_REASON",
    "WorktreeHotStatus",
    "can_descend",
    "category_for_kind",
    "check_worktree_hot",
    "evaluate_fs_candidate",
    "find_worktree_dir",
    "is_protected",
    "match_report_only",
    "resolve_scan_roots",
    "scan_all",
]
