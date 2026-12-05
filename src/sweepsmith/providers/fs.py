"""Read-only filesystem provider for dependency/build folders, caches, temp dirs, scratch, and logs."""

from __future__ import annotations

import fnmatch
import os
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from sweepsmith.config import RepoConfig, load_repo_config, matches_repo_glob
from sweepsmith.detect import (
    find_present_markers,
    is_symlink_escaping,
    normalize_fs_path,
)
from sweepsmith.engine import can_descend, evaluate_fs_candidate, is_protected
from sweepsmith.exclude import EXCLUDED_REASON
from sweepsmith.model import (
    DEFAULT_SCAN_JOBS,
    ActionKind,
    ActionSpec,
    Cls,
    Item,
    ScanContext,
    Verdict,
    make_item_id,
)
from sweepsmith.rules import Rule

DU_BATCH_SIZE = 50
_MAX_NOT_SCANNED_WARNING_PATHS = 5


@dataclass(frozen=True)
class _PendingCandidate:
    """Deferred fs candidate awaiting batched du sizing before verdict evaluation."""

    path: Path
    kind: str
    rule_id: str | None
    cls: Cls
    action: ActionSpec
    undo: str
    prove: tuple[str, ...]
    min_age_days: float
    min_size_mb: float
    item_mtime: float
    marker_mtimes: tuple[float, ...]
    owner: str | None
    repo_config: RepoConfig | None
    repo_rel_path: str | None
    markers_ok: bool = True
    tier: str | None = None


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


def _parse_du_line(raw_line: str) -> tuple[str, tuple[int | None, str | None]] | None:
    line = raw_line.rstrip("\r\n")
    if not line.strip():
        return None
    if "\t" in line:
        kb_part, out_path = line.split("\t", 1)
    else:
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            return None
        kb_part, out_path = parts
    kb_token = kb_part.strip()
    try:
        kb = int(kb_token)
    except ValueError:
        return out_path, (None, f"invalid du output: {kb_token!r}")
    if kb < 0:
        return out_path, (None, f"negative du output: {kb}")
    return out_path, (kb * 1024, None)


def _stderr_mentions_path(stderr_lines: list[str], path_str: str) -> bool:
    prefix_slash = (path_str.rstrip("/") + "/") if path_str != "/" else None
    quoted_single = f"'{path_str}'"
    quoted_double = f'"{path_str}"'
    colon = f"{path_str}:"
    for line in stderr_lines:
        if colon in line or quoted_single in line or quoted_double in line:
            return True
        if prefix_slash is not None and prefix_slash in line:
            return True
    return False


def _measure_du_batch(
    paths: Sequence[Path], ctx: ScanContext
) -> dict[str, tuple[int | None, str | None]]:
    """Measure directory/file byte sizes in a single batched `du -skP -- ...` call."""
    if not paths:
        return {}

    path_strs = [os.fspath(p) for p in paths]
    res = ctx.runner.run(["du", "-skP", "--", *path_strs])
    if res.returncode is None:
        reason = res.reason or "du failed"
        return {p: (None, reason) for p in path_strs}

    parsed: dict[str, tuple[int | None, str | None]] = {}
    has_stdout_lines = False
    for raw_line in res.stdout.splitlines():
        if raw_line.strip():
            has_stdout_lines = True
        item = _parse_du_line(raw_line)
        if item is not None:
            parsed[item[0]] = item[1]

    if not res.ok and not parsed:
        reason = res.reason or "du failed"
        return {p: (None, reason) for p in path_strs}

    stderr_lines = [ln for ln in res.stderr.splitlines() if ln.strip()] if not res.ok else []
    results: dict[str, tuple[int | None, str | None]] = {}
    for p in path_strs:
        if p not in parsed:
            if not res.ok:
                results[p] = (None, res.reason or "du failed")
            elif not has_stdout_lines:
                results[p] = (None, "empty du output")
            else:
                results[p] = (None, "path omitted from du output")
            continue

        size_bytes, err = parsed[p]
        if err is None and stderr_lines and _stderr_mentions_path(stderr_lines, p):
            results[p] = (None, res.reason or "du reported error for path")
        else:
            results[p] = (size_bytes, err)
    return results


def _size_candidates(
    pending: Sequence[_PendingCandidate],
    ctx: ScanContext,
    *,
    batch_size: int,
    serial: bool,
) -> dict[str, tuple[int | None, str | None]]:
    if not pending:
        return {}
    if serial:
        return {os.fspath(c.path): _measure_du_bytes(c.path, ctx) for c in pending}

    step = max(1, int(batch_size))
    batches = [
        [c.path for c in pending[i : i + step]]
        for i in range(0, len(pending), step)
    ]
    jobs = max(1, int(getattr(ctx, "jobs", DEFAULT_SCAN_JOBS)))
    sizes: dict[str, tuple[int | None, str | None]] = {}

    if jobs == 1 or len(batches) == 1:
        for batch in batches:
            sizes.update(_measure_du_batch(batch, ctx))
        return sizes

    with ThreadPoolExecutor(max_workers=min(jobs, len(batches))) as executor:
        futures = [executor.submit(_measure_du_batch, batch, ctx) for batch in batches]
        for fut in futures:
            sizes.update(fut.result())
    return sizes


def _deadline_exceeded(ctx: ScanContext) -> bool:
    deadline = getattr(ctx, "deadline", None)
    return deadline is not None and time.monotonic() >= deadline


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


def _factory_roots_norm(ctx: ScanContext) -> set[str]:
    return {
        normalize_fs_path(p) for p in getattr(ctx.machine, "factory_artifact_roots", ())
    }


def _scope_rules(rules: list[Rule], current_dir: Path, ctx: ScanContext) -> list[Rule]:
    """Keep rules with ``roots_from`` only when scanning directly inside a configured root."""
    if not any(r.roots_from for r in rules):
        return rules
    roots = _factory_roots_norm(ctx)
    here_ok = normalize_fs_path(current_dir) in roots
    return [r for r in rules if not r.roots_from or here_ok]


def _warn_factory_roots(fs_rules: list[Rule], ctx: ScanContext) -> None:
    scoped = [r for r in fs_rules if r.roots_from]
    if not scoped:
        return
    ids = ", ".join(r.id for r in scoped)
    configured = tuple(getattr(ctx.machine, "factory_artifact_roots", ()))
    if not configured:
        ctx.warnings.append(
            f"rule(s) {ids} need 'factory_artifact_roots' in machine.toml (no default): "
            "not set, so they produce no candidates"
        )
        return
    for root in configured:
        norm = normalize_fs_path(root)
        inside = False
        for scan_root in ctx.roots:
            base = normalize_fs_path(scan_root)
            if norm == base or norm.startswith(base.rstrip(os.sep) + os.sep):
                inside = True
                break
        if not inside:
            ctx.warnings.append(
                f"factory_artifact_roots entry {root} is not inside any scan root; "
                f"rule(s) {ids} will not match there"
            )


def _device_of(path: Path) -> int | None:
    try:
        return os.stat(path).st_dev
    except OSError:
        return None


class FsProvider:
    """Read-only filesystem scanner driven by TOML rules, machine config, and repo config."""

    def __init__(self, *, batch_size: int = DU_BATCH_SIZE, _serial: bool = False) -> None:
        self._batch_size = max(1, int(batch_size))
        self._serial = _serial
        self._root_devs: dict[str, int | None] = {}

    def scan(self, ctx: ScanContext) -> Iterable[Item]:
        fs_rules = [r for r in ctx.rules if isinstance(r, Rule) and r.provider == "fs"]
        subpath_rules = [r for r in fs_rules if r.find.subpaths]
        name_rules = [r for r in fs_rules if r.find.names]
        _warn_factory_roots(fs_rules, ctx)
        seen_paths: set[str] = set()
        items: list[Item] = []
        pending: list[_PendingCandidate] = []
        not_scanned_paths: list[Path] = []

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

            if _deadline_exceeded(ctx):
                not_scanned_paths.extend(self._remaining_top_level_dirs(root, ctx))
                continue

            self._walk_root(
                root=root,
                ctx=ctx,
                subpath_rules=subpath_rules,
                name_rules=name_rules,
                seen_paths=seen_paths,
                items=items,
                pending=pending,
                not_scanned_paths=not_scanned_paths,
            )

        if not_scanned_paths:
            unique_not_scanned = list(
                dict.fromkeys(os.fspath(p) for p in not_scanned_paths)
            )
            ctx_not_scanned = getattr(ctx, "not_scanned", None)
            if isinstance(ctx_not_scanned, list):
                ctx_not_scanned.extend(unique_not_scanned)
            preview = ", ".join(unique_not_scanned[:_MAX_NOT_SCANNED_WARNING_PATHS])
            extra = len(unique_not_scanned) - _MAX_NOT_SCANNED_WARNING_PATHS
            suffix = f" (+{extra} more)" if extra > 0 else ""
            ctx.warnings.append(
                f"budget exceeded; {len(unique_not_scanned)} path(s) not scanned: "
                f"{preview}{suffix}"
            )

        sizes = _size_candidates(
            pending,
            ctx,
            batch_size=self._batch_size,
            serial=self._serial,
        )
        for cand in pending:
            size_bytes, size_err = sizes.get(
                os.fspath(cand.path), (None, "size unknown")
            )
            items.append(
                evaluate_fs_candidate(
                    path=cand.path,
                    kind=cand.kind,
                    rule_id=cand.rule_id,
                    cls=cand.cls,
                    action=cand.action,
                    undo=cand.undo,
                    prove=cand.prove,
                    min_age_days=cand.min_age_days,
                    min_size_mb=cand.min_size_mb,
                    size_bytes=size_bytes,
                    size_unsure_reason=size_err,
                    item_mtime=cand.item_mtime,
                    marker_mtimes=cand.marker_mtimes,
                    owner=cand.owner,
                    ctx=ctx,
                    repo_config=cand.repo_config,
                    repo_rel_path=cand.repo_rel_path,
                    is_symlink_entry=False,
                    markers_ok=cand.markers_ok,
                    tier=cand.tier,
                )
            )

        return items

    def _remaining_top_level_dirs(self, root: Path, ctx: ScanContext) -> list[Path]:
        extra_protected = getattr(ctx.machine, "protected", ())
        mc_path = getattr(ctx, "machine_config_path", None)
        if not can_descend(
            root,
            home=ctx.home,
            state_dir=ctx.state_dir,
            machine_config_path=mc_path,
            extra_protected=extra_protected,
            roots=ctx.roots,
        ):
            return []
        try:
            with os.scandir(root) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return [root]

        dirs: list[Path] = []
        for entry in entries:
            if entry.name == ".sweepsmith.toml":
                continue
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            entry_path = Path(entry.path)
            if can_descend(
                entry_path,
                home=ctx.home,
                state_dir=ctx.state_dir,
                machine_config_path=mc_path,
                extra_protected=extra_protected,
                roots=ctx.roots,
            ):
                dirs.append(entry_path)
        return dirs if dirs else [root]

    def _scan_directory(
        self,
        *,
        current_dir: Path,
        inherited_repo_cfg: RepoConfig | None,
        root: Path,
        ctx: ScanContext,
        subpath_rules: list[Rule],
        name_rules: list[Rule],
        seen_paths: set[str],
        items: list[Item],
        pending: list[_PendingCandidate],
    ) -> list[tuple[Path, RepoConfig | None]]:
        extra_protected = getattr(ctx.machine, "protected", ())
        mc_path = getattr(ctx, "machine_config_path", None)
        root_key = os.fspath(root)
        if root_key not in self._root_devs:
            self._root_devs[root_key] = _device_of(root)
        root_dev = self._root_devs[root_key]
        if not can_descend(
            current_dir,
            home=ctx.home,
            state_dir=ctx.state_dir,
            machine_config_path=mc_path,
            extra_protected=extra_protected,
            roots=ctx.roots,
        ):
            return []

        subpath_rules = _scope_rules(subpath_rules, current_dir, ctx)
        name_rules = _scope_rules(name_rules, current_dir, ctx)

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
            return []

        child_dirs: list[tuple[Path, RepoConfig | None]] = []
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
                    child_dirs.append((entry_path, active_repo_cfg))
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

            exclude = getattr(ctx, "exclude", None)
            if exclude and exclude.matches(entry_path):
                # Excluded: reported as keep, never descended, never sized.
                seen_paths.add(norm_entry)
                items.append(
                    Item(
                        id=make_item_id("fs", "excluded", os.fspath(entry_path)),
                        provider="fs",
                        kind="excluded",
                        path=os.fspath(entry_path),
                        size_bytes=0,
                        age_days=max(0.0, (ctx.now - lstat.st_mtime) / 86400.0),
                        owner=None,
                        cls=Cls.UNKNOWN,
                        verdict=Verdict.KEEP,
                        reason=EXCLUDED_REASON,
                        action=ActionSpec(ActionKind.REPORT),
                        undo="",
                    )
                )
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
                            tier=matched_rule.tier if matched_rule is not None else None,
                        )
                    )
                continue

            # 1. Temp prefix matching (directories)
            if entry_is_dir:
                is_temp, temp_owner = _match_temp_prefix(entry.name, ctx, active_repo_cfg)
                if is_temp:
                    seen_paths.add(norm_entry)
                    pending.append(
                        _PendingCandidate(
                            path=entry_path,
                            kind="temp",
                            rule_id=None,
                            cls=Cls.REGENERABLE,
                            action=ActionSpec(ActionKind.RMTREE),
                            undo="",
                            prove=("not_open", "not_symlink", "inside_root"),
                            min_age_days=1.0,
                            min_size_mb=0.0,
                            item_mtime=lstat.st_mtime,
                            marker_mtimes=(),
                            owner=temp_owner,
                            repo_config=active_repo_cfg,
                            repo_rel_path=repo_rel,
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

                pending.append(
                    _PendingCandidate(
                        path=entry_path,
                        kind=rule.find.kind or "other",
                        rule_id=rule.id,
                        cls=rule.cls,
                        action=rule.action,
                        undo=rule.rebuild,
                        prove=rule.prove,
                        min_age_days=rule.min_age_days,
                        min_size_mb=rule.min_size_mb,
                        item_mtime=lstat.st_mtime,
                        marker_mtimes=marker_mtimes,
                        owner=active_repo_cfg.owner if active_repo_cfg else None,
                        repo_config=active_repo_cfg,
                        repo_rel_path=repo_rel,
                        markers_ok=markers_ok,
                        tier=rule.tier,
                    )
                )
                continue

            # 3. Repo-declared custom build outputs
            if (
                active_repo_cfg is not None
                and repo_rel is not None
                and active_repo_cfg.outputs
                and any(matches_repo_glob(repo_rel, pat) for pat in active_repo_cfg.outputs)
            ):
                seen_paths.add(norm_entry)
                pending.append(
                    _PendingCandidate(
                        path=entry_path,
                        kind="build",
                        rule_id=None,
                        cls=Cls.REGENERABLE,
                        action=ActionSpec(ActionKind.RMTREE),
                        undo="project build",
                        prove=("not_open", "not_symlink", "inside_root"),
                        min_age_days=7.0,
                        min_size_mb=0.0,
                        item_mtime=lstat.st_mtime,
                        marker_mtimes=(),
                        owner=active_repo_cfg.owner,
                        repo_config=active_repo_cfg,
                        repo_rel_path=repo_rel,
                    )
                )
                continue

            if entry_is_dir:
                if root_dev is not None and lstat.st_dev != root_dev:
                    # A mounted volume: never walk into it.
                    continue
                child_dirs.append((entry_path, active_repo_cfg))

        return child_dirs

    def _walk_root(
        self,
        *,
        root: Path,
        ctx: ScanContext,
        subpath_rules: list[Rule],
        name_rules: list[Rule],
        seen_paths: set[str],
        items: list[Item],
        pending: list[_PendingCandidate],
        not_scanned_paths: list[Path],
    ) -> None:
        top_level_dirs = self._scan_directory(
            current_dir=root,
            inherited_repo_cfg=None,
            root=root,
            ctx=ctx,
            subpath_rules=subpath_rules,
            name_rules=name_rules,
            seen_paths=seen_paths,
            items=items,
            pending=pending,
        )

        for idx, (top_dir, top_repo_cfg) in enumerate(top_level_dirs):
            if _deadline_exceeded(ctx):
                not_scanned_paths.extend(d for d, _ in top_level_dirs[idx:])
                break

            sub_stack: list[tuple[Path, RepoConfig | None]] = [(top_dir, top_repo_cfg)]
            incomplete = False
            while sub_stack:
                cur_dir, cur_repo_cfg = sub_stack.pop()
                child_dirs = self._scan_directory(
                    current_dir=cur_dir,
                    inherited_repo_cfg=cur_repo_cfg,
                    root=root,
                    ctx=ctx,
                    subpath_rules=subpath_rules,
                    name_rules=name_rules,
                    seen_paths=seen_paths,
                    items=items,
                    pending=pending,
                )
                if _deadline_exceeded(ctx) and (child_dirs or sub_stack):
                    incomplete = True
                    break
                sub_stack.extend(child_dirs)

            if incomplete:
                not_scanned_paths.append(top_dir)
                not_scanned_paths.extend(d for d, _ in top_level_dirs[idx + 1 :])
                break


def get_provider() -> FsProvider:
    """Factory used by dynamic provider discovery."""
    return FsProvider()


__all__ = ["DU_BATCH_SIZE", "FsProvider", "get_provider"]
