"""Safety engine: protected paths, thresholds, unsure fail-closed rule, and verdicts."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Sequence

from sweepsmith.config import RepoConfig, default_machine_config_path, matches_repo_glob
from sweepsmith.detect import is_path_inside_roots, is_symlink_escaping, normalize_fs_path
from sweepsmith.model import ActionKind, ActionSpec, Cls, Item, ScanContext, Verdict, make_item_id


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


def _has_sensitive_segment(parts: tuple[str, ...]) -> bool:
    for idx, seg in enumerate(parts):
        if seg == ".git" or seg.startswith(".env"):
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


def is_protected(
    path: Path | str,
    *,
    home: Path,
    state_dir: Path,
    machine_config_path: Path | None = None,
    extra_protected: Iterable[Path] = (),
) -> bool:
    """Return True if path is covered by built-in or machine-configured protection."""
    norm_path, parts = _norm_parts(path)
    if _has_sensitive_segment(parts):
        return True

    norm_state = normalize_fs_path(state_dir)
    if _is_equal_or_under(norm_path, norm_state):
        return True

    norm_home_cfg = normalize_fs_path(home / ".config" / "sweepsmith")
    if _is_equal_or_under(norm_path, norm_home_cfg):
        return True

    if machine_config_path is not None:
        if _is_equal_or_under(norm_path, normalize_fs_path(machine_config_path)):
            return True
    else:
        default_mc = default_machine_config_path(home)
        if _is_equal_or_under(norm_path, normalize_fs_path(default_mc)):
            return True

    for extra in extra_protected:
        if _is_equal_or_under(norm_path, normalize_fs_path(extra)):
            return True

    norm_home = normalize_fs_path(home)
    if norm_path != norm_home and _is_equal_or_under(norm_path, norm_home):
        rel = Path(norm_path).relative_to(Path(norm_home))
        rel_parts = rel.parts
        if rel_parts:
            top = rel_parts[0]
            if top.startswith(".") or top == "Library":
                if not _matches_scannable_home_subpath(rel_parts):
                    return True

    return False


def can_descend(
    dir_path: Path | str,
    *,
    home: Path,
    state_dir: Path,
    machine_config_path: Path | None = None,
    extra_protected: Iterable[Path] = (),
) -> bool:
    """Return True if the directory walker may descend into dir_path."""
    if not is_protected(
        dir_path,
        home=home,
        state_dir=state_dir,
        machine_config_path=machine_config_path,
        extra_protected=extra_protected,
    ):
        return True

    # Allow walking through protected ancestor containers (such as ~/.cache or ~/Library)
    # ONLY when they lead toward an explicitly scannable cache subpath and are not themselves
    # matched by sensitive segment, state_dir, or machine extra_protected.
    norm_path, parts = _norm_parts(dir_path)
    if _has_sensitive_segment(parts):
        return False
    if _is_equal_or_under(norm_path, normalize_fs_path(state_dir)):
        return False
    for extra in extra_protected:
        if _is_equal_or_under(norm_path, normalize_fs_path(extra)):
            return False

    norm_home = normalize_fs_path(home)
    if norm_path == norm_home:
        return True
    if _is_equal_or_under(norm_path, norm_home):
        rel_parts = Path(norm_path).relative_to(Path(norm_home)).parts
        return _is_ancestor_of_scannable_home_subpath(rel_parts)
    return False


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
        )

    extra_protected = getattr(ctx.machine, "protected", ())
    if is_protected(
        path,
        home=ctx.home,
        state_dir=ctx.state_dir,
        extra_protected=extra_protected,
    ):
        return make_keep("protected path")

    symlink_flag = path.is_symlink() if is_symlink_entry is None else is_symlink_entry
    if "not_symlink" in prove and symlink_flag:
        if is_symlink_escaping(path, ctx.roots):
            return make_keep("symlink outside root", final_cls=Cls.FOREIGN)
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

    if repo_config is not None and repo_rel_path is not None:
        if any(matches_repo_glob(repo_rel_path, pat) for pat in repo_config.keep):
            return make_keep("kept by .sweepsmith.toml")

    if age_days < min_age_days:
        return make_keep(f"recent ({age_days:.1f}d < {min_age_days:g}d)")

    min_bytes = int(min_size_mb * 1024 * 1024)
    if safe_size < min_bytes:
        return make_keep(f"below size threshold ({safe_size} < {min_bytes} bytes)")

    if cls in (Cls.FOREIGN, Cls.UNKNOWN):
        return make_keep(f"{cls} item is report only")

    if action.kind == ActionKind.REPORT:
        return make_keep("report only")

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
        reason="stale and unused",
        action=action,
        undo=undo,
        rule_id=rule_id,
        category=category,
    )


def scan_all(
    ctx: ScanContext,
    providers: Sequence[object] | None = None,
) -> list[Item]:
    """Run all providers and enforce final protected-path filtering."""
    if providers is None:
        from sweepsmith.providers import discover_providers

        active_providers = discover_providers()
    else:
        active_providers = list(providers)

    extra_protected = getattr(ctx.machine, "protected", ())
    results: list[Item] = []
    for provider in active_providers:
        for item in provider.scan(ctx):  # type: ignore[attr-defined]
            if is_protected(
                item.path,
                home=ctx.home,
                state_dir=ctx.state_dir,
                extra_protected=extra_protected,
            ):
                continue
            results.append(item)

    results.sort(key=lambda it: (it.provider, it.path, it.id))
    return results


__all__ = [
    "can_descend",
    "category_for_kind",
    "evaluate_fs_candidate",
    "is_protected",
    "scan_all",
]
