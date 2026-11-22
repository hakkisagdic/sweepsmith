"""Read-only filesystem provider for dependency/build folders, caches, temp dirs, scratch, and logs."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Iterable

from sweepsmith.config import RepoConfig, load_repo_config
from sweepsmith.detect import find_present_markers, is_symlink_escaping, normalize_fs_path
from sweepsmith.engine import can_descend, evaluate_fs_candidate, is_protected
from sweepsmith.model import ActionKind, ActionSpec, Cls, Item, ScanContext
from sweepsmith.rules import Rule


def _measure_du_bytes(path: Path, ctx: ScanContext) -> tuple[int | None, str | None]:
    res = ctx.runner.run(["du", "-skP", os.fspath(path)])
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


def _matches_prefix_or_glob(name: str, pattern: str) -> bool:
    if any(ch in pattern for ch in "*?["):
        return fnmatch.fnmatchcase(name, pattern)
    return name.startswith(pattern)


def _match_temp_prefix(
    name: str, ctx: ScanContext, repo_cfg: RepoConfig | None
) -> tuple[bool, str | None]:
    if name.startswith("com.apple."):
        return False, None
    for pat, owner in ctx.machine.temp_prefixes.items():
        if _matches_prefix_or_glob(name, pat):
            return True, owner
    if repo_cfg is not None:
        for pat in repo_cfg.tmp_prefixes:
            if _matches_prefix_or_glob(name, pat):
                return True, repo_cfg.owner
    return False, None


def _entry_matches_type(
    entry_is_dir: bool, entry_is_file: bool, entry_is_symlink: bool, expected_type: str
) -> bool:
    if entry_is_symlink:
        return True
    if expected_type == "dir":
        return entry_is_dir
    if expected_type == "file":
        return entry_is_file
    if expected_type == "any":
        return entry_is_dir or entry_is_file
    return False


def _rel_posix(path: Path, base: Path) -> str | None:
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        norm_p = Path(normalize_fs_path(path))
        norm_b = Path(normalize_fs_path(base))
        try:
            return norm_p.relative_to(norm_b).as_posix()
        except ValueError:
            return None


def _match_subpath_rule(
    entry_path: Path,
    root: Path,
    ctx: ScanContext,
    subpath_rules: list[Rule],
    *,
    entry_is_dir: bool,
    entry_is_file: bool,
    entry_is_symlink: bool,
) -> Rule | None:
    rel_root = _rel_posix(entry_path, root)
    rel_home = _rel_posix(entry_path, ctx.home)
    candidates = {rel for rel in (rel_root, rel_home) if rel}
    if not candidates:
        return None
    for rule in subpath_rules:
        if not _entry_matches_type(
            entry_is_dir, entry_is_file, entry_is_symlink, rule.find.entry_type
        ):
            continue
        if any(sp in candidates for sp in rule.find.subpaths):
            return rule
    return None


def _match_name_rule(
    name: str,
    name_rules: list[Rule],
    *,
    entry_is_dir: bool,
    entry_is_file: bool,
    entry_is_symlink: bool,
) -> Rule | None:
    for rule in name_rules:
        if not _entry_matches_type(
            entry_is_dir, entry_is_file, entry_is_symlink, rule.find.entry_type
        ):
            continue
        if any(fnmatch.fnmatchcase(name, pat) for pat in rule.find.names):
            return rule
    return None


class FsProvider:
    """Read-only filesystem scanner driven by TOML rules, machine config, and repo config."""

    def scan(self, ctx: ScanContext) -> Iterable[Item]:
        fs_rules = [r for r in ctx.rules if isinstance(r, Rule) and r.provider == "fs"]
        subpath_rules = [r for r in fs_rules if r.find.subpaths]
        name_rules = [r for r in fs_rules if r.find.names]
        seen_paths: set[str] = set()
        items: list[Item] = []

        for root in ctx.roots:
            if not os.path.lexists(root):
                ctx.warnings.append(f"scan root does not exist: {root}")
                continue
            if root.is_symlink():
                if is_symlink_escaping(root, ctx.roots):
                    st = os.lstat(root)
                    items.append(
                        evaluate_fs_candidate(
                            path=root,
                            kind="symlink",
                            rule_id=None,
                            cls=Cls.FOREIGN,
                            action=ActionSpec(ActionKind.REPORT),
                            undo="",
                            prove=("not_symlink", "inside_root"),
                            min_age_days=0.0,
                            min_size_mb=0.0,
                            size_bytes=0,
                            size_unsure_reason=None,
                            item_mtime=st.st_mtime,
                            marker_mtimes=(),
                            owner=None,
                            ctx=ctx,
                            is_symlink_entry=True,
                        )
                    )
                continue
            if not root.is_dir():
                continue

            self._walk_root(
                root=root,
                ctx=ctx,
                subpath_rules=subpath_rules,
                name_rules=name_rules,
                seen_paths=seen_paths,
                items=items,
            )

        return items

    def _walk_root(
        self,
        *,
        root: Path,
        ctx: ScanContext,
        subpath_rules: list[Rule],
        name_rules: list[Rule],
        seen_paths: set[str],
        items: list[Item],
    ) -> None:
        stack: list[tuple[Path, RepoConfig | None]] = [(root, None)]
        extra_protected = getattr(ctx.machine, "protected", ())
        mc_path = getattr(ctx, "machine_config_path", None)

        while stack:
            current_dir, inherited_repo_cfg = stack.pop()
            if not can_descend(
                current_dir,
                home=ctx.home,
                state_dir=ctx.state_dir,
                machine_config_path=mc_path,
                extra_protected=extra_protected,
                roots=ctx.roots,
            ):
                continue

            active_repo_cfg = inherited_repo_cfg
            cfg_candidate = current_dir / ".sweepsmith.toml"
            if os.path.lexists(cfg_candidate):
                loaded_repo = load_repo_config(
                    cfg_candidate, repo_root=current_dir, warnings=ctx.warnings
                )
                if loaded_repo is not None:
                    active_repo_cfg = loaded_repo

            try:
                with os.scandir(current_dir) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                ctx.warnings.append(f"cannot read directory {current_dir}: {exc}")
                continue

            for entry in entries:
                if entry.name == ".sweepsmith.toml":
                    continue
                entry_path = Path(entry.path)
                norm_entry = normalize_fs_path(entry_path)
                if norm_entry in seen_paths:
                    continue

                entry_is_symlink = entry.is_symlink()
                entry_is_dir = not entry_is_symlink and entry.is_dir(follow_symlinks=False)
                entry_is_file = not entry_is_symlink and entry.is_file(follow_symlinks=False)

                if is_protected(
                    entry_path,
                    home=ctx.home,
                    state_dir=ctx.state_dir,
                    machine_config_path=mc_path,
                    extra_protected=extra_protected,
                    roots=ctx.roots,
                ):
                    if entry_is_dir and can_descend(
                        entry_path,
                        home=ctx.home,
                        state_dir=ctx.state_dir,
                        machine_config_path=mc_path,
                        extra_protected=extra_protected,
                        roots=ctx.roots,
                    ):
                        stack.append((entry_path, active_repo_cfg))
                    continue

                repo_rel = (
                    _rel_posix(entry_path, active_repo_cfg.repo_root)
                    if active_repo_cfg is not None
                    else None
                )

                try:
                    lstat = os.lstat(entry_path)
                except OSError as exc:
                    ctx.warnings.append(f"cannot stat {entry_path}: {exc}")
                    continue

                if entry_is_symlink:
                    matched_rule = _match_subpath_rule(
                        entry_path,
                        root,
                        ctx,
                        subpath_rules,
                        entry_is_dir=False,
                        entry_is_file=False,
                        entry_is_symlink=True,
                    ) or _match_name_rule(
                        entry.name,
                        name_rules,
                        entry_is_dir=False,
                        entry_is_file=False,
                        entry_is_symlink=True,
                    )
                    if matched_rule is not None or is_symlink_escaping(entry_path, ctx.roots):
                        seen_paths.add(norm_entry)
                        kind = (
                            (matched_rule.find.kind or "other")
                            if matched_rule is not None
                            else "symlink"
                        )
                        rule_id = matched_rule.id if matched_rule is not None else None
                        cls = matched_rule.cls if matched_rule is not None else Cls.FOREIGN
                        prove = (
                            matched_rule.prove
                            if matched_rule is not None
                            else ("not_symlink", "inside_root")
                        )
                        items.append(
                            evaluate_fs_candidate(
                                path=entry_path,
                                kind=kind,
                                rule_id=rule_id,
                                cls=cls,
                                action=ActionSpec(ActionKind.REPORT),
                                undo=matched_rule.rebuild if matched_rule else "",
                                prove=prove,
                                min_age_days=matched_rule.min_age_days if matched_rule else 0.0,
                                min_size_mb=matched_rule.min_size_mb if matched_rule else 0.0,
                                size_bytes=0,
                                size_unsure_reason=None,
                                item_mtime=lstat.st_mtime,
                                marker_mtimes=(),
                                owner=active_repo_cfg.owner if active_repo_cfg else None,
                                ctx=ctx,
                                repo_config=active_repo_cfg,
                                repo_rel_path=repo_rel,
                                is_symlink_entry=True,
                            )
                        )
                    continue

                # 1. Temp prefix matching (directories)
                if entry_is_dir:
                    is_temp, temp_owner = _match_temp_prefix(entry.name, ctx, active_repo_cfg)
                    if is_temp:
                        seen_paths.add(norm_entry)
                        size_bytes, size_err = _measure_du_bytes(entry_path, ctx)
                        items.append(
                            evaluate_fs_candidate(
                                path=entry_path,
                                kind="temp",
                                rule_id=None,
                                cls=Cls.REGENERABLE,
                                action=ActionSpec(ActionKind.RMTREE),
                                undo="",
                                prove=("not_open", "not_symlink", "inside_root"),
                                min_age_days=1.0,
                                min_size_mb=0.0,
                                size_bytes=size_bytes,
                                size_unsure_reason=size_err,
                                item_mtime=lstat.st_mtime,
                                marker_mtimes=(),
                                owner=temp_owner,
                                ctx=ctx,
                                repo_config=active_repo_cfg,
                                repo_rel_path=repo_rel,
                                is_symlink_entry=False,
                            )
                        )
                        continue

                # 2. Rule matching (subpath first, then name)
                rule = _match_subpath_rule(
                    entry_path,
                    root,
                    ctx,
                    subpath_rules,
                    entry_is_dir=entry_is_dir,
                    entry_is_file=entry_is_file,
                    entry_is_symlink=False,
                ) or _match_name_rule(
                    entry.name,
                    name_rules,
                    entry_is_dir=entry_is_dir,
                    entry_is_file=entry_is_file,
                    entry_is_symlink=False,
                )

                if rule is not None:
                    seen_paths.add(norm_entry)
                    marker_mtimes: tuple[float, ...] = ()
                    markers_ok = True
                    if rule.find.beside:
                        markers = find_present_markers(current_dir, rule.find.beside)
                        markers_ok = len(markers) > 0
                        mtimes: list[float] = []
                        for m in markers:
                            try:
                                mtimes.append(os.lstat(m).st_mtime)
                            except OSError:
                                pass
                        marker_mtimes = tuple(mtimes)

                    size_bytes, size_err = _measure_du_bytes(entry_path, ctx)
                    items.append(
                        evaluate_fs_candidate(
                            path=entry_path,
                            kind=rule.find.kind or "other",
                            rule_id=rule.id,
                            cls=rule.cls,
                            action=rule.action,
                            undo=rule.rebuild,
                            prove=rule.prove,
                            min_age_days=rule.min_age_days,
                            min_size_mb=rule.min_size_mb,
                            size_bytes=size_bytes,
                            size_unsure_reason=size_err,
                            item_mtime=lstat.st_mtime,
                            marker_mtimes=marker_mtimes,
                            owner=active_repo_cfg.owner if active_repo_cfg else None,
                            ctx=ctx,
                            repo_config=active_repo_cfg,
                            repo_rel_path=repo_rel,
                            is_symlink_entry=False,
                            markers_ok=markers_ok,
                        )
                    )
                    continue

                # 3. Repo-declared custom build outputs
                if active_repo_cfg is not None and repo_rel is not None and active_repo_cfg.outputs:
                    from sweepsmith.config import matches_repo_glob

                    if any(matches_repo_glob(repo_rel, pat) for pat in active_repo_cfg.outputs):
                        seen_paths.add(norm_entry)
                        size_bytes, size_err = _measure_du_bytes(entry_path, ctx)
                        items.append(
                            evaluate_fs_candidate(
                                path=entry_path,
                                kind="build",
                                rule_id=None,
                                cls=Cls.REGENERABLE,
                                action=ActionSpec(ActionKind.RMTREE),
                                undo="project build",
                                prove=("not_open", "not_symlink", "inside_root"),
                                min_age_days=7.0,
                                min_size_mb=0.0,
                                size_bytes=size_bytes,
                                size_unsure_reason=size_err,
                                item_mtime=lstat.st_mtime,
                                marker_mtimes=(),
                                owner=active_repo_cfg.owner,
                                ctx=ctx,
                                repo_config=active_repo_cfg,
                                repo_rel_path=repo_rel,
                                is_symlink_entry=False,
                            )
                        )
                        continue

                if entry_is_dir:
                    stack.append((entry_path, active_repo_cfg))


def get_provider() -> FsProvider:
    """Factory used by dynamic provider discovery."""
    return FsProvider()


__all__ = ["FsProvider", "get_provider"]
