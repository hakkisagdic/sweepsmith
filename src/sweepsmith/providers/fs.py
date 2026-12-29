"""Read-only filesystem provider for dependency/build folders, caches, temp dirs, scratch, and logs."""

from __future__ import annotations

import fnmatch
import gzip
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from urllib.parse import quote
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
from sweepsmith.rules import KeepSpec, Rule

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
    keep: KeepSpec | None = None
    size_hint: int | None = None
    standalone: bool = False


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
    if getattr(res, "timed_out", False) and len(paths) > 1:
        # One time limit for many large folders is not a verdict on each of them.
        sizes: dict[str, tuple[int | None, str | None]] = {}
        for path, path_str in zip(paths, path_strs, strict=True):
            sizes[path_str] = (
                (None, "budget exceeded")
                if _deadline_exceeded(ctx)
                else _measure_du_bytes(path, ctx)
            )
        return sizes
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


_ROOTS_SETTINGS = {
    "factory_artifact_roots": "direct",
    "backup_roots": "tree",
}


def _norm_set(paths: Iterable[Path]) -> set[str]:
    return {normalize_fs_path(p) for p in paths}


def _is_under(norm_path: str, norm_bases: Iterable[str]) -> bool:
    for base in norm_bases:
        if norm_path == base or norm_path.startswith(base.rstrip(os.sep) + os.sep):
            return True
    return False


def _scope_rules(rules: list[Rule], current_dir: Path, ctx: ScanContext) -> list[Rule]:
    """Keep ``roots_from`` rules only where their machine setting allows them.

    ``factory_artifact_roots`` rules apply directly inside a configured root;
    ``backup_roots`` rules apply anywhere below a root and never below ``backup_exclude``.
    """
    if not any(r.roots_from for r in rules):
        return rules
    here = normalize_fs_path(current_dir)
    verdicts: dict[str, bool] = {}
    for setting, mode in _ROOTS_SETTINGS.items():
        roots = _norm_set(getattr(ctx.machine, setting, ()))
        if mode == "direct":
            ok = here in roots
        else:
            ok = _is_under(here, roots) and not _is_under(
                here, _norm_set(getattr(ctx.machine, "backup_exclude", ()))
            )
        verdicts[setting] = ok
    return [r for r in rules if not r.roots_from or verdicts.get(r.roots_from, False)]


def _warn_scoped_roots(fs_rules: list[Rule], ctx: ScanContext) -> None:
    for setting in _ROOTS_SETTINGS:
        scoped = [r for r in fs_rules if r.roots_from == setting]
        if not scoped:
            continue
        ids = ", ".join(r.id for r in scoped)
        configured = tuple(getattr(ctx.machine, setting, ()))
        if not configured:
            ctx.warnings.append(
                f"rule(s) {ids} need '{setting}' in machine.toml (no default): "
                "not set, so they produce no candidates"
            )
            continue
        for root in configured:
            norm = normalize_fs_path(root)
            if not any(_is_under(norm, [normalize_fs_path(r)]) for r in ctx.roots):
                ctx.warnings.append(
                    f"{setting} entry {root} is not inside any scan root; "
                    f"rule(s) {ids} will not match there"
                )


# --- backup retention (rules with `keep`) -----------------------------------------------

_DATE_STAMP = r"-\d{8}(?:-\d{6})?"
_BAK_RE = re.compile(r"^(?P<base>.+?)\.bak(?:[-.].*)?$")
_STAMP_TAIL_RE = re.compile(_DATE_STAMP + r"$")
_KNOWN_EXTS = (".sql.gz", ".sqlite3", ".sqlite", ".dump", ".sql", ".db", ".gz")


def _strip_date_stamp(name: str) -> str | None:
    """Remove a trailing or pre-extension ``-YYYYMMDD[-HHMMSS]``; None if absent."""
    m = _STAMP_TAIL_RE.search(name)
    if m and m.start() > 0:
        return name[: m.start()]
    for ext in _KNOWN_EXTS:
        if name.endswith(ext):
            stem = name[: -len(ext)]
            m = _STAMP_TAIL_RE.search(stem)
            if m and m.start() > 0:
                return stem[: m.start()] + ext
    return None


def backup_source_name(name: str) -> str | None:
    """Return the source file name a backup copy belongs to, or None when unknown."""
    base: str | None = None
    m = _BAK_RE.match(name)
    if m:
        base = m.group("base")
    elif name.endswith(".orig") and len(name) > len(".orig"):
        base = name[: -len(".orig")]
    if base is not None:
        return _strip_date_stamp(base) or base
    return _strip_date_stamp(name)


def _verify_mode_for(name: str, modes: tuple[str, ...]) -> str | None:
    lower = name.lower()
    if modes == ("none",):
        return "none"
    if len(modes) == 1:
        return modes[0]
    if "sqlite" in modes and lower.endswith((".db", ".sqlite", ".sqlite3")):
        return "sqlite"
    if "gzip" in modes and lower.endswith(".gz"):
        return "gzip"
    return None


def _verify_copy(path: Path, mode: str) -> bool:
    """Read-only integrity check of one backup copy."""
    try:
        if mode == "none":
            return True
        if mode == "sqlite":
            uri = f"file:{quote(os.fspath(path))}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=1.0)
            try:
                rows = conn.execute("PRAGMA integrity_check").fetchall()
            finally:
                conn.close()
            return rows == [("ok",)]
        if mode == "gzip":
            with gzip.open(path, "rb") as fh:
                while fh.read(1 << 20):
                    pass
            return True
    except (OSError, EOFError, sqlite3.Error, ValueError):
        return False
    return False


def _kept_by_policy(
    members: list[tuple[int, float]], keep: KeepSpec, pending: list[_PendingCandidate]
) -> dict[int, str]:
    """Pick copies to retain. ``members`` are (pending index, mtime)."""
    ordered = sorted(members, key=lambda m: (m[1], os.fspath(pending[m[0]].path)), reverse=True)
    kept: dict[int, str] = {}
    for idx, _ in ordered[: keep.newest]:
        kept[idx] = "newest"
    for label, count, key_fn in (
        ("daily", keep.daily, lambda t: datetime.fromtimestamp(t, timezone.utc).date()),
        (
            "weekly",
            keep.weekly,
            lambda t: datetime.fromtimestamp(t, timezone.utc).isocalendar()[:2],
        ),
    ):
        if count <= 0:
            continue
        seen: list[object] = []
        for idx, mtime in ordered:
            bucket = key_fn(mtime)
            if bucket in seen:
                continue
            if len(seen) >= count:
                break
            seen.append(bucket)
            kept.setdefault(idx, label)
    return kept


def _apply_retention(pending: list[_PendingCandidate], ctx: ScanContext) -> dict[int, str]:
    """Group `keep` candidates by source and return pending index -> forced keep reason."""
    groups: dict[tuple[str, str, int], list[tuple[int, float]]] = {}
    forced: dict[int, str] = {}
    for idx, cand in enumerate(pending):
        if cand.keep is None:
            continue
        source = backup_source_name(cand.path.name)
        if source is None:
            forced[idx] = "unsure: backup source unknown"
            continue
        key = (os.fspath(cand.path.parent), source, id(cand.keep))
        groups.setdefault(key, []).append((idx, cand.item_mtime))

    for (_, source, _), members in groups.items():
        keep = pending[members[0][0]].keep
        assert keep is not None
        kept = _kept_by_policy(members, keep, pending)
        ordered_kept = sorted(kept, key=lambda i: pending[i].item_mtime, reverse=True)
        verified = False
        for idx in ordered_kept:
            path = pending[idx].path
            mode = _verify_mode_for(path.name, keep.verify)
            if mode is not None and _verify_copy(path, mode):
                verified = True
                break
        for idx, _ in members:
            if not verified:
                forced[idx] = (
                    f"unsure: no verified copy in group {source!r} "
                    f"(verify={'|'.join(keep.verify)})"
                )
            elif idx in kept:
                forced[idx] = f"kept by retention ({kept[idx]})"
    return forced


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
        _warn_scoped_roots(fs_rules, ctx)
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

        forced = _apply_retention(pending, ctx)
        sizes = _size_candidates(
            [c for c in pending if c.size_hint is None],
            ctx,
            batch_size=self._batch_size,
            serial=self._serial,
        )
        for idx, cand in enumerate(pending):
            if cand.size_hint is not None:
                size_bytes, size_err = cand.size_hint, None
            else:
                size_bytes, size_err = sizes.get(
                    os.fspath(cand.path), (None, "size unknown")
                )
            force_reason = forced.get(idx)
            if (
                cand.keep is not None
                and force_reason is None
                and (ctx.now - cand.item_mtime) / 86400.0 < cand.min_age_days
            ):
                age = max(0.0, (ctx.now - cand.item_mtime) / 86400.0)
                force_reason = f"recent ({age:.1f}d < {cand.min_age_days:g}d)"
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
                    force_keep_reason=force_reason,
                    report_candidate=cand.keep is not None,
                    standalone=cand.standalone,
                    candidate_reason=(
                        "backup beyond retention" if cand.keep is not None else "stale and unused"
                    ),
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
                        keep=rule.keep,
                        size_hint=lstat.st_size if rule.keep is not None else None,
                        standalone=rule.roots_from == "factory_artifact_roots",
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
