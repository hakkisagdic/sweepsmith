"""Reversible quarantine engine for `apply`, `restore`, and gated `purge`."""

from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import re
import shutil
import stat
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sweepsmith.detect import is_path_inside_roots, normalize_fs_path
from sweepsmith.engine import is_protected, scan_all
from sweepsmith.exclude import EXCLUDED_REASON, ExcludeList
from sweepsmith.history import parse_utc_timestamp
from sweepsmith.model import ActionKind, Cls, Item, ScanContext, Verdict
from sweepsmith.report import format_bytes

QUARANTINE_DIR_NAME = "quarantine"
MANIFEST_NAME = "manifest.jsonl"
LEDGER_NAME = "ledger.jsonl"
LOCK_NAME = "quarantine.lock"
DEFAULT_MAX_GB = 60.0
DEFAULT_PURGE_HOURS = 48.0
BYTES_PER_GB = 1024**3
MANIFEST_ID_RE = re.compile(r"^\d{8}-\d{6}/\d+$")


class QuarantineLockError(RuntimeError):
    """Raised when another sweepsmith quarantine operation already holds the lock."""


class PlanLoadError(ValueError):
    """Raised when a plan JSON input cannot be parsed or fails validation."""


class PurgeDisabledError(PermissionError):
    """Raised when purge is invoked without purge_enabled=true or explicit opt-in."""


@dataclass(frozen=True)
class PlanEntry:
    """Single item selection parsed from `sweepsmith plan --json` output."""

    id: str
    path: str
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class ApplyItemResult:
    """Outcome for one plan item processed by `apply_plan`."""

    id: str
    path: str
    status: str
    reason: str = ""
    size_bytes: int = 0
    rule_id: str | None = None
    cls: str | None = None
    action: str | None = None
    rebuild: str = ""
    manifest_id: str | None = None
    quarantine_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "status": self.status,
            "reason": self.reason,
            "size_bytes": self.size_bytes,
            "rule_id": self.rule_id,
            "cls": self.cls,
            "action": self.action,
            "rebuild": self.rebuild,
            "manifest_id": self.manifest_id,
            "quarantine_path": self.quarantine_path,
        }


@dataclass(frozen=True)
class ApplyResult:
    """Full summary of an `apply` run (dry-run or `--yes`)."""

    dry_run: bool
    quarantine_dir: Path
    max_gb: float
    max_bytes: int
    stopped_by_max_gb: bool
    results: tuple[ApplyItemResult, ...]
    warnings: tuple[str, ...] = ()

    @property
    def moved_items(self) -> tuple[ApplyItemResult, ...]:
        return tuple(
            r for r in self.results if r.status in ("would_quarantine", "quarantined")
        )

    @property
    def skipped_items(self) -> tuple[ApplyItemResult, ...]:
        return tuple(r for r in self.results if r.status == "skipped")

    @property
    def moved_bytes(self) -> int:
        return sum(r.size_bytes for r in self.moved_items)

    @property
    def exit_code(self) -> int:
        return 0 if not self.skipped_items else 4

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "quarantine_dir": os.fspath(self.quarantine_dir),
            "max_gb": self.max_gb,
            "max_bytes": self.max_bytes,
            "stopped_by_max_gb": self.stopped_by_max_gb,
            "moved_count": len(self.moved_items),
            "skipped_count": len(self.skipped_items),
            "moved_bytes": self.moved_bytes,
            "warnings": list(self.warnings),
            "results": [r.to_dict() for r in self.results],
        }


@dataclass(frozen=True)
class ManifestEntry:
    """Current reconstructed state of one entry in quarantine/manifest.jsonl."""

    id: str
    original_path: str
    quarantine_path: str
    size_bytes: int
    rule_id: str | None
    time: str
    rebuild: str
    state: str
    kind: str | None = None
    cls: str | None = None
    action: str | None = None


@dataclass(frozen=True)
class RestoreResult:
    """Outcome of restoring a quarantined entry back to its original path."""

    ok: bool
    target: str
    manifest_id: str | None
    original_path: str | None
    quarantine_path: str | None
    size_bytes: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "target": self.target,
            "manifest_id": self.manifest_id,
            "original_path": self.original_path,
            "quarantine_path": self.quarantine_path,
            "size_bytes": self.size_bytes,
            "message": self.message,
        }


@dataclass(frozen=True)
class PurgeItemResult:
    """Outcome for one quarantined entry inspected by `purge_quarantine`."""

    manifest_id: str
    quarantine_path: str
    original_path: str
    size_bytes: int
    status: str
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "quarantine_path": self.quarantine_path,
            "original_path": self.original_path,
            "size_bytes": self.size_bytes,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class PurgeResult:
    """Aggregate summary of a `purge` invocation."""

    ok: bool
    quarantine_dir: Path
    older_than_hours: float
    results: tuple[PurgeItemResult, ...]
    message: str = ""

    @property
    def purged_items(self) -> tuple[PurgeItemResult, ...]:
        return tuple(r for r in self.results if r.status == "purged")

    @property
    def purged_bytes(self) -> int:
        return sum(r.size_bytes for r in self.purged_items)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "quarantine_dir": os.fspath(self.quarantine_dir),
            "older_than_hours": self.older_than_hours,
            "purged_count": len(self.purged_items),
            "purged_bytes": self.purged_bytes,
            "message": self.message,
            "results": [r.to_dict() for r in self.results],
        }


@contextmanager
def quarantine_lock(state_dir: Path) -> Iterator[Path]:
    """Acquire an exclusive non-blocking flock on `<state-dir>/quarantine.lock`."""
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / LOCK_NAME
    if os.path.islink(lock_path):
        raise QuarantineLockError(f"refused: lockfile must not be a symlink: {lock_path}")

    fh = lock_path.open("a+", encoding="utf-8")
    locked = False
    try:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                raise QuarantineLockError(
                    f"another sweepsmith quarantine run holds lock {lock_path}"
                ) from exc
            raise QuarantineLockError(f"cannot lock {lock_path}: {exc}") from exc
        yield lock_path
    finally:
        if locked:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def load_plan_entries(raw_text: str, *, source: str = "<plan>") -> tuple[PlanEntry, ...]:
    """Parse and validate `sweepsmith plan --json` payload into PlanEntry records."""
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise PlanLoadError(f"{source}: invalid JSON: {exc}") from exc

    if not isinstance(data, Mapping):
        raise PlanLoadError(f"{source}: plan payload must be a JSON object")

    if "schema_version" in data:
        sv = data["schema_version"]
        if isinstance(sv, bool) or sv != 1:
            raise PlanLoadError(f"{source}: unsupported plan schema_version {sv!r}")

    raw_plan = data.get("plan")
    if not isinstance(raw_plan, list):
        raise PlanLoadError(f"{source}: plan payload missing 'plan' list")

    entries: list[PlanEntry] = []
    for idx, raw_item in enumerate(raw_plan):
        if not isinstance(raw_item, Mapping):
            raise PlanLoadError(f"{source}: plan[{idx}] must be an object")
        item_id = raw_item.get("id")
        item_path = raw_item.get("path")
        if not isinstance(item_id, str) or not item_id.strip():
            raise PlanLoadError(f"{source}: plan[{idx}] missing valid 'id'")
        if not isinstance(item_path, str) or not item_path.strip():
            raise PlanLoadError(f"{source}: plan[{idx}] missing valid 'path'")
        entries.append(PlanEntry(id=item_id, path=item_path, raw=dict(raw_item)))
    return tuple(entries)


def _append_jsonl_fsync(path: Path, record: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def load_manifest(manifest_path: Path) -> tuple[dict[str, ManifestEntry], list[str]]:
    """Replay append-only manifest.jsonl into current entries keyed by manifest id."""
    warnings: list[str] = []
    if not manifest_path.exists():
        return {}, warnings

    entries: dict[str, ManifestEntry] = {}
    raw_lines = manifest_path.read_text(encoding="utf-8").splitlines()
    for line_no, raw_line in enumerate(raw_lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            warnings.append(f"manifest line {line_no}: invalid JSON ({exc})")
            continue
        if not isinstance(row, Mapping):
            warnings.append(f"manifest line {line_no}: expected JSON object")
            continue

        event = row.get("event", "quarantine")
        entry_id = row.get("id")
        if not isinstance(entry_id, str) or not entry_id:
            warnings.append(f"manifest line {line_no}: missing entry id")
            continue

        if event == "quarantine":
            orig = row.get("original_path")
            qpath = row.get("quarantine_path")
            size_val = row.get("size_bytes", 0)
            ts_val = row.get("time", "")
            if not isinstance(orig, str) or not isinstance(qpath, str) or not isinstance(ts_val, str):
                warnings.append(f"manifest line {line_no}: invalid quarantine record")
                continue
            safe_size = (
                int(size_val)
                if isinstance(size_val, int) and not isinstance(size_val, bool) and size_val >= 0
                else 0
            )
            rule_id = row.get("rule_id")
            rebuild = row.get("rebuild")
            entries[entry_id] = ManifestEntry(
                id=entry_id,
                original_path=orig,
                quarantine_path=qpath,
                size_bytes=safe_size,
                rule_id=rule_id if isinstance(rule_id, str) else None,
                time=ts_val,
                rebuild=rebuild if isinstance(rebuild, str) else "",
                state="quarantined",
                kind=row.get("kind") if isinstance(row.get("kind"), str) else None,
                cls=row.get("cls") if isinstance(row.get("cls"), str) else None,
                action=row.get("action") if isinstance(row.get("action"), str) else None,
            )
        elif event == "restore":
            existing = entries.get(entry_id)
            if existing is not None:
                entries[entry_id] = ManifestEntry(
                    id=existing.id,
                    original_path=existing.original_path,
                    quarantine_path=existing.quarantine_path,
                    size_bytes=existing.size_bytes,
                    rule_id=existing.rule_id,
                    time=existing.time,
                    rebuild=existing.rebuild,
                    state="restored",
                    kind=existing.kind,
                    cls=existing.cls,
                    action=existing.action,
                )
        elif event == "purge":
            existing = entries.get(entry_id)
            if existing is not None:
                entries[entry_id] = ManifestEntry(
                    id=existing.id,
                    original_path=existing.original_path,
                    quarantine_path=existing.quarantine_path,
                    size_bytes=existing.size_bytes,
                    rule_id=existing.rule_id,
                    time=existing.time,
                    rebuild=existing.rebuild,
                    state="purged",
                    kind=existing.kind,
                    cls=existing.cls,
                    action=existing.action,
                )
    return entries, warnings


def _has_symlink_under_root(target: Path, roots: Sequence[Path]) -> bool:
    if os.path.islink(target):
        return True

    norm_target = normalize_fs_path(target)
    best_root_parts = -1
    best_rel_parts: tuple[str, ...] = ()
    best_base: Path | None = None

    for root in roots:
        norm_root = normalize_fs_path(root)
        if norm_target == norm_root:
            return os.path.islink(root)
        if norm_root == "/" or norm_target.startswith(norm_root + "/"):
            rel = Path(norm_target).relative_to(Path(norm_root))
            root_depth = len(Path(norm_root).parts)
            if root_depth > best_root_parts:
                best_root_parts = root_depth
                best_rel_parts = rel.parts
                best_base = Path(os.path.realpath(root))

    if best_base is None:
        return False

    cur = best_base
    for part in best_rel_parts:
        cur = cur / part
        if os.path.islink(cur):
            return True
    return False


def _device_for_existing_or_ancestor(
    path: Path, dev_of: Callable[[Path], int] | None
) -> int | None:
    cur = Path(os.path.abspath(os.fspath(path)))
    while True:
        if os.path.lexists(cur):
            if dev_of is not None:
                return dev_of(cur)
            try:
                return os.lstat(cur).st_dev
            except OSError:
                return None
        parent = cur.parent
        if parent == cur:
            return None
        cur = parent


def _is_strictly_under(child_real: Path, parent_real: Path) -> bool:
    return child_real != parent_real and child_real.is_relative_to(parent_real)


def _validate_quarantine_dir(quarantine_dir: Path, home: Path | None = None) -> Path:
    if os.path.islink(quarantine_dir):
        raise ValueError(
            f"refused: quarantine directory must not be a symlink: {quarantine_dir}"
        )
    q_real = Path(os.path.realpath(quarantine_dir))
    if q_real == Path("/"):
        raise ValueError("refused: quarantine directory cannot resolve to '/'")
    if home is not None and q_real == Path(os.path.realpath(home)):
        raise ValueError("refused: quarantine directory cannot resolve to home")
    return q_real


def _append_apply_ledger(
    ledger_path: Path,
    *,
    when: datetime,
    path_str: str,
    size_bytes: int,
    rule_id: str | None,
    cls: str | None,
    action: str | None,
    undo: str,
    outcome: str,
    manifest_id: str | None = None,
    quarantine_path: str | None = None,
) -> None:
    record = {
        "when": when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": "apply",
        "object": path_str,
        "manifest_id": manifest_id,
        "quarantine_path": quarantine_path,
        "size": size_bytes,
        "rule": rule_id,
        "class": cls,
        "action": action,
        "undo": undo,
        "outcome": outcome,
    }
    _append_jsonl_fsync(ledger_path, record)


def _is_excluded(exclude: ExcludeList, path: str) -> bool:
    """True when the path, or its symlink-resolved form, is on the exclude list."""
    if exclude.matches(path):
        return True
    try:
        return exclude.matches(os.path.realpath(path))
    except (OSError, ValueError):
        return False


def apply_plan(
    plan_entries: Sequence[PlanEntry],
    *,
    ctx: ScanContext,
    yes: bool = False,
    max_gb: float = DEFAULT_MAX_GB,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    providers: Sequence[object] | None = None,
    dev_of: Callable[[Path], int] | None = None,
) -> ApplyResult:
    """Re-verify planned items against a fresh scan and quarantine eligible items."""
    if isinstance(max_gb, bool) or not math.isfinite(max_gb) or max_gb <= 0:
        raise ValueError(f"max_gb must be a finite number > 0, got {max_gb!r}")

    max_bytes = round(float(max_gb) * BYTES_PER_GB)
    quarantine_dir = ctx.state_dir / QUARANTINE_DIR_NAME
    manifest_path = quarantine_dir / MANIFEST_NAME
    ledger_path = ctx.state_dir / LEDGER_NAME

    def _run() -> ApplyResult:
        fresh_items = scan_all(ctx, providers=providers)
        fresh_by_key: dict[tuple[str, str], Item] = {
            (it.id, it.path): it for it in fresh_items
        }
        extra_protected = getattr(ctx.machine, "protected", ())
        batch_dt = now().astimezone(UTC)
        batch_stamp = batch_dt.strftime("%Y%m%d-%H%M%S")
        item_ts = batch_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        if os.path.islink(quarantine_dir):
            raise ValueError(
                f"refused: quarantine directory must not be a symlink: {quarantine_dir}"
            )
        q_dev = _device_for_existing_or_ancestor(quarantine_dir, dev_of)
        q_real = Path(os.path.realpath(quarantine_dir))

        seen_keys: set[tuple[str, str]] = set()
        results: list[ApplyItemResult] = []
        moved_bytes = 0
        stopped_by_max_gb = False
        next_seq = 1

        def record_skip(
            entry: PlanEntry,
            reason: str,
            *,
            fresh: Item | None = None,
        ) -> None:
            item_res = ApplyItemResult(
                id=entry.id,
                path=entry.path,
                status="skipped",
                reason=reason,
                size_bytes=fresh.size_bytes if fresh is not None else 0,
                rule_id=fresh.rule_id if fresh is not None else None,
                cls=str(fresh.cls) if fresh is not None else None,
                action=str(fresh.action.kind) if fresh is not None else None,
                rebuild=fresh.undo if fresh is not None else "",
            )
            results.append(item_res)
            if yes:
                _append_apply_ledger(
                    ledger_path,
                    when=now(),
                    path_str=entry.path,
                    size_bytes=item_res.size_bytes,
                    rule_id=item_res.rule_id,
                    cls=item_res.cls,
                    action=item_res.action,
                    undo=item_res.rebuild or "none",
                    outcome=f"skipped: {reason}",
                )

        for entry in plan_entries:
            key = (entry.id, entry.path)
            if key in seen_keys:
                record_skip(entry, "duplicate plan entry")
                continue
            seen_keys.add(key)

            if stopped_by_max_gb:
                record_skip(entry, f"stopped: max-gb limit reached ({max_gb:g} GiB)")
                continue

            if ctx.exclude and _is_excluded(ctx.exclude, entry.path):
                record_skip(entry, EXCLUDED_REASON)
                continue

            fresh = fresh_by_key.get(key)
            if fresh is None:
                target = Path(entry.path)
                if (
                    not os.path.isabs(entry.path)
                    or ".." in target.parts
                    or not is_path_inside_roots(target, ctx.roots)
                ):
                    record_skip(entry, "outside scan roots")
                elif is_protected(
                    target,
                    home=ctx.home,
                    state_dir=ctx.state_dir,
                    machine_config_path=ctx.machine_config_path,
                    extra_protected=extra_protected,
                    roots=ctx.roots,
                ):
                    record_skip(entry, "protected path")
                elif not os.path.lexists(target):
                    record_skip(entry, "path no longer exists")
                elif os.path.islink(target) or _has_symlink_under_root(target, ctx.roots):
                    record_skip(entry, "path is a symlink")
                else:
                    record_skip(entry, "not a candidate in fresh scan")
                continue

            if fresh.verdict != Verdict.CANDIDATE:
                record_skip(entry, f"not a candidate ({fresh.reason})", fresh=fresh)
                continue

            if fresh.cls != Cls.REGENERABLE:
                record_skip(
                    entry,
                    f"class '{fresh.cls.value}' is never executed",
                    fresh=fresh,
                )
                continue

            action_kind = str(fresh.action.kind)
            if action_kind == str(ActionKind.COMMAND):
                record_skip(entry, "command actions not supported", fresh=fresh)
                continue
            if action_kind not in (
                str(ActionKind.RMTREE),
                str(ActionKind.QUARANTINE),
            ):
                record_skip(entry, f"action '{action_kind}' not supported", fresh=fresh)
                continue

            if fresh.provider != "fs":
                record_skip(
                    entry,
                    f"provider '{fresh.provider}' not supported",
                    fresh=fresh,
                )
                continue

            target = Path(fresh.path)
            if not os.path.isabs(fresh.path) or ".." in target.parts:
                record_skip(entry, "outside scan roots", fresh=fresh)
                continue
            if is_protected(
                target,
                home=ctx.home,
                state_dir=ctx.state_dir,
                machine_config_path=ctx.machine_config_path,
                extra_protected=extra_protected,
                roots=ctx.roots,
            ):
                record_skip(entry, "protected path", fresh=fresh)
                continue
            if not is_path_inside_roots(target, ctx.roots):
                record_skip(entry, "outside scan roots", fresh=fresh)
                continue

            try:
                st = os.lstat(target)
            except FileNotFoundError:
                record_skip(entry, "path no longer exists", fresh=fresh)
                continue
            except OSError as exc:
                record_skip(entry, f"cannot stat path: {exc}", fresh=fresh)
                continue

            if stat.S_ISLNK(st.st_mode) or _has_symlink_under_root(target, ctx.roots):
                record_skip(entry, "path is a symlink", fresh=fresh)
                continue

            src_dev = dev_of(target) if dev_of is not None else st.st_dev
            if q_dev is None or src_dev != q_dev:
                record_skip(
                    entry,
                    "cross-volume move refused (never copies)",
                    fresh=fresh,
                )
                continue

            if moved_bytes + fresh.size_bytes > max_bytes:
                stopped_by_max_gb = True
                record_skip(
                    entry,
                    f"max-gb limit reached ({max_gb:g} GiB)",
                    fresh=fresh,
                )
                continue

            if not yes:
                preview_id = f"{batch_stamp}/{next_seq}"
                next_seq += 1
                moved_bytes += fresh.size_bytes
                results.append(
                    ApplyItemResult(
                        id=fresh.id,
                        path=fresh.path,
                        status="would_quarantine",
                        reason="verified candidate (dry-run)",
                        size_bytes=fresh.size_bytes,
                        rule_id=fresh.rule_id,
                        cls=str(fresh.cls),
                        action=action_kind,
                        rebuild=fresh.undo,
                        manifest_id=preview_id,
                        quarantine_path=os.fspath(quarantine_dir / preview_id),
                    )
                )
                continue

            batch_dir = quarantine_dir / batch_stamp
            batch_dir.mkdir(parents=True, exist_ok=True)
            if os.path.islink(quarantine_dir) or os.path.islink(batch_dir):
                record_skip(entry, "quarantine directory is a symlink", fresh=fresh)
                continue

            actual_q_dev = (
                dev_of(batch_dir)
                if dev_of is not None
                else os.lstat(batch_dir).st_dev
            )
            if src_dev != actual_q_dev:
                record_skip(
                    entry,
                    "cross-volume move refused (never copies)",
                    fresh=fresh,
                )
                continue

            seq = next_seq
            while os.path.lexists(batch_dir / str(seq)):
                seq += 1
            next_seq = seq + 1
            dest = batch_dir / str(seq)
            manifest_id = f"{batch_stamp}/{seq}"

            dest_real = Path(os.path.realpath(batch_dir)) / str(seq)
            if not _is_strictly_under(dest_real, q_real):
                record_skip(
                    entry,
                    "destination resolves outside quarantine directory",
                    fresh=fresh,
                )
                continue

            try:
                os.rename(target, dest)
            except OSError as exc:
                if exc.errno == errno.EXDEV:
                    record_skip(
                        entry,
                        "cross-volume move refused (never copies)",
                        fresh=fresh,
                    )
                else:
                    record_skip(entry, f"rename failed: {exc}", fresh=fresh)
                continue

            manifest_record = {
                "event": "quarantine",
                "id": manifest_id,
                "original_path": fresh.path,
                "quarantine_path": os.fspath(dest),
                "size_bytes": fresh.size_bytes,
                "rule_id": fresh.rule_id,
                "item_id": fresh.id,
                "kind": fresh.kind,
                "cls": str(fresh.cls),
                "action": action_kind,
                "time": item_ts,
                "rebuild": fresh.undo,
            }
            try:
                _append_jsonl_fsync(manifest_path, manifest_record)
            except OSError as exc:
                try:
                    os.rename(dest, target)
                except OSError:
                    pass
                record_skip(entry, f"manifest write failed: {exc}", fresh=fresh)
                continue

            _append_apply_ledger(
                ledger_path,
                when=now(),
                path_str=fresh.path,
                size_bytes=fresh.size_bytes,
                rule_id=fresh.rule_id,
                cls=str(fresh.cls),
                action=action_kind,
                undo=f"sweepsmith restore {manifest_id}",
                outcome=f"quarantined ({manifest_id})",
                manifest_id=manifest_id,
                quarantine_path=os.fspath(dest),
            )
            moved_bytes += fresh.size_bytes
            results.append(
                ApplyItemResult(
                    id=fresh.id,
                    path=fresh.path,
                    status="quarantined",
                    reason="quarantined",
                    size_bytes=fresh.size_bytes,
                    rule_id=fresh.rule_id,
                    cls=str(fresh.cls),
                    action=action_kind,
                    rebuild=fresh.undo,
                    manifest_id=manifest_id,
                    quarantine_path=os.fspath(dest),
                )
            )

        return ApplyResult(
            dry_run=not yes,
            quarantine_dir=quarantine_dir,
            max_gb=float(max_gb),
            max_bytes=max_bytes,
            stopped_by_max_gb=stopped_by_max_gb,
            results=tuple(results),
            warnings=tuple(ctx.warnings),
        )

    if yes:
        with quarantine_lock(ctx.state_dir):
            return _run()
    return _run()


def _select_restore_entry(
    target: str, entries: Mapping[str, ManifestEntry]
) -> tuple[ManifestEntry | None, str | None]:
    if target in entries:
        return entries[target], None

    norm_target = normalize_fs_path(target)
    matches = [
        entry
        for entry in entries.values()
        if entry.original_path == target
        or normalize_fs_path(entry.original_path) == norm_target
    ]
    if not matches:
        return None, f"refused: no quarantine entry found for {target!r}"

    active = [m for m in matches if m.state == "quarantined"]
    if len(active) == 1:
        return active[0], None
    if len(active) > 1:
        ids = ", ".join(m.id for m in active)
        return None, (
            f"refused: multiple quarantined entries match {target!r}; "
            f"pass a manifest id ({ids})"
        )
    return matches[-1], None


def restore_item(
    target: str,
    *,
    state_dir: Path,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    dev_of: Callable[[Path], int] | None = None,
) -> RestoreResult:
    """Restore one quarantined entry by manifest id or original path without overwriting."""
    cleaned = target.strip()
    if not cleaned:
        return RestoreResult(
            ok=False,
            target=target,
            manifest_id=None,
            original_path=None,
            quarantine_path=None,
            size_bytes=0,
            message="refused: empty restore target",
        )

    quarantine_dir = state_dir / QUARANTINE_DIR_NAME
    manifest_path = quarantine_dir / MANIFEST_NAME
    ledger_path = state_dir / LEDGER_NAME

    if not manifest_path.exists():
        return RestoreResult(
            ok=False,
            target=cleaned,
            manifest_id=None,
            original_path=None,
            quarantine_path=None,
            size_bytes=0,
            message=f"refused: no quarantine manifest found at {manifest_path}",
        )

    with quarantine_lock(state_dir):
        def fail(
            msg: str,
            entry: ManifestEntry | None = None,
        ) -> RestoreResult:
            _append_jsonl_fsync(
                ledger_path,
                {
                    "when": now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "kind": "restore",
                    "object": entry.original_path if entry else cleaned,
                    "manifest_id": entry.id if entry else None,
                    "quarantine_path": entry.quarantine_path if entry else None,
                    "size": entry.size_bytes if entry else 0,
                    "rule": entry.rule_id if entry else None,
                    "class": entry.cls if entry else None,
                    "undo": "none",
                    "outcome": msg,
                },
            )
            return RestoreResult(
                ok=False,
                target=cleaned,
                manifest_id=entry.id if entry else None,
                original_path=entry.original_path if entry else None,
                quarantine_path=entry.quarantine_path if entry else None,
                size_bytes=entry.size_bytes if entry else 0,
                message=msg,
            )

        try:
            q_real = _validate_quarantine_dir(quarantine_dir)
        except ValueError as exc:
            return fail(str(exc))

        entries, _ = load_manifest(manifest_path)
        entry, lookup_err = _select_restore_entry(cleaned, entries)
        if lookup_err is not None or entry is None:
            return fail(lookup_err or f"refused: entry {cleaned!r} not found")

        orig_path = Path(entry.original_path)
        if os.path.lexists(orig_path):
            return fail(f"refused: target already exists: {orig_path}", entry)

        if entry.state == "restored":
            return fail(f"refused: entry {entry.id} was already restored", entry)
        if entry.state == "purged":
            return fail(f"refused: entry {entry.id} was already purged", entry)

        if not MANIFEST_ID_RE.match(entry.id):
            return fail(f"refused: invalid manifest id {entry.id!r}", entry)

        q_path = Path(entry.quarantine_path)
        expected_q_path = quarantine_dir / entry.id
        if os.path.islink(q_path) or os.path.islink(q_path.parent):
            return fail(f"refused: quarantined path is a symlink: {q_path}", entry)

        q_entry_real = Path(os.path.realpath(q_path))
        expected_real = Path(os.path.realpath(expected_q_path))
        if not _is_strictly_under(q_entry_real, q_real) or q_entry_real != expected_real:
            return fail(
                f"refused: quarantined path resolves outside quarantine directory: {q_path}",
                entry,
            )

        if not os.path.lexists(q_path):
            return fail(f"refused: quarantined payload missing at {q_path}", entry)

        orig_parent = orig_path.parent
        if (
            not os.path.lexists(orig_parent)
            or os.path.islink(orig_parent)
            or not orig_parent.is_dir()
        ):
            return fail(
                f"refused: parent directory does not exist: {orig_parent}",
                entry,
            )

        q_dev = dev_of(q_path) if dev_of is not None else os.lstat(q_path).st_dev
        p_dev = (
            dev_of(orig_parent)
            if dev_of is not None
            else os.lstat(orig_parent).st_dev
        )
        if q_dev != p_dev:
            return fail("refused: cross-volume restore not supported", entry)

        try:
            os.rename(q_path, orig_path)
        except OSError as exc:
            return fail(f"refused: restore rename failed: {exc}", entry)

        ts_str = now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        _append_jsonl_fsync(
            manifest_path,
            {
                "event": "restore",
                "id": entry.id,
                "original_path": entry.original_path,
                "quarantine_path": entry.quarantine_path,
                "time": ts_str,
            },
        )
        _append_jsonl_fsync(
            ledger_path,
            {
                "when": ts_str,
                "kind": "restore",
                "object": entry.original_path,
                "manifest_id": entry.id,
                "quarantine_path": entry.quarantine_path,
                "size": entry.size_bytes,
                "rule": entry.rule_id,
                "class": entry.cls,
                "undo": "none",
                "outcome": f"restored ({entry.id})",
            },
        )
        return RestoreResult(
            ok=True,
            target=cleaned,
            manifest_id=entry.id,
            original_path=entry.original_path,
            quarantine_path=entry.quarantine_path,
            size_bytes=entry.size_bytes,
            message=f"restored {entry.id} -> {entry.original_path}",
        )


def _purge_entry_path(entry_path: Path, quarantine_real: Path) -> None:
    """Delete one verified entry located strictly inside `quarantine_real`."""
    if os.path.islink(entry_path) or os.path.islink(entry_path.parent):
        raise ValueError(f"refused: symlink inside quarantine: {entry_path}")

    entry_real = Path(os.path.realpath(entry_path))
    if not _is_strictly_under(entry_real, quarantine_real):
        raise ValueError(
            f"refused: path {entry_path} resolves outside quarantine directory {quarantine_real}"
        )

    st = os.lstat(entry_path)
    if stat.S_ISDIR(st.st_mode):
        shutil.rmtree(entry_path)
    else:
        os.unlink(entry_path)

    batch_dir = entry_path.parent
    if not os.path.islink(batch_dir):
        batch_real = Path(os.path.realpath(batch_dir))
        if _is_strictly_under(batch_real, quarantine_real):
            try:
                os.rmdir(batch_dir)
            except OSError:
                pass


def purge_quarantine(
    *,
    state_dir: Path,
    older_than_hours: float = DEFAULT_PURGE_HOURS,
    enabled: bool = False,
    target_dir: Path | str | None = None,
    home: Path | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    exclude: ExcludeList | None = None,
) -> PurgeResult:
    """Permanently remove expired entries strictly inside `<state-dir>/quarantine`."""
    if not enabled:
        raise PurgeDisabledError(
            "purge is disabled by default; set purge_enabled = true in machine.toml "
            "or pass --i-know-purge-deletes"
        )

    if (
        isinstance(older_than_hours, bool)
        or not math.isfinite(older_than_hours)
        or older_than_hours < 0
    ):
        raise ValueError(
            f"older_than_hours must be finite and >= 0, got {older_than_hours!r}"
        )

    quarantine_dir = state_dir / QUARANTINE_DIR_NAME
    manifest_path = quarantine_dir / MANIFEST_NAME
    ledger_path = state_dir / LEDGER_NAME

    try:
        q_real = _validate_quarantine_dir(quarantine_dir, home=home)
    except ValueError as exc:
        return PurgeResult(
            ok=False,
            quarantine_dir=quarantine_dir,
            older_than_hours=float(older_than_hours),
            results=(),
            message=str(exc),
        )

    scope_real: Path | None = None
    if target_dir is not None:
        raw_dir = Path(target_dir)
        if os.path.islink(raw_dir):
            return PurgeResult(
                ok=False,
                quarantine_dir=quarantine_dir,
                older_than_hours=float(older_than_hours),
                results=(),
                message=f"refused: purge directory must not be a symlink: {raw_dir}",
            )
        scope_real = Path(os.path.realpath(raw_dir))
        if scope_real != q_real and not _is_strictly_under(scope_real, q_real):
            return PurgeResult(
                ok=False,
                quarantine_dir=quarantine_dir,
                older_than_hours=float(older_than_hours),
                results=(),
                message=(
                    f"refused: purge path {raw_dir} resolves outside quarantine "
                    f"directory {quarantine_dir}"
                ),
            )

    if not manifest_path.exists():
        return PurgeResult(
            ok=True,
            quarantine_dir=quarantine_dir,
            older_than_hours=float(older_than_hours),
            results=(),
            message="nothing to purge",
        )

    with quarantine_lock(state_dir):
        entries, _ = load_manifest(manifest_path)
        current_dt = now().astimezone(UTC)
        current_iso = current_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        cutoff_seconds = float(older_than_hours) * 3600.0
        results: list[PurgeItemResult] = []
        had_refusal = False

        for entry in entries.values():
            if entry.state != "quarantined":
                continue

            if not MANIFEST_ID_RE.match(entry.id):
                had_refusal = True
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="refused",
                        reason="invalid manifest id outside quarantine layout",
                    )
                )
                continue

            q_path = Path(entry.quarantine_path)
            if os.path.islink(q_path) or os.path.islink(q_path.parent):
                had_refusal = True
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="refused",
                        reason="symlink inside quarantine",
                    )
                )
                continue

            q_entry_real = Path(os.path.realpath(q_path))
            expected_real = Path(os.path.realpath(quarantine_dir / entry.id))
            if not _is_strictly_under(q_entry_real, q_real) or q_entry_real != expected_real:
                had_refusal = True
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="refused",
                        reason="entry path resolves outside quarantine directory",
                    )
                )
                continue

            if scope_real is not None and not (
                q_entry_real == scope_real or q_entry_real.is_relative_to(scope_real)
            ):
                continue

            if exclude and _is_excluded(exclude, entry.original_path):
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="skipped",
                        reason=EXCLUDED_REASON,
                    )
                )
                continue

            entry_dt = parse_utc_timestamp(entry.time)
            if entry_dt is None:
                had_refusal = True
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="refused",
                        reason="invalid timestamp in manifest",
                    )
                )
                continue

            age_seconds = (current_dt - entry_dt).total_seconds()
            eligible = (
                age_seconds >= 0.0
                if older_than_hours == 0
                else age_seconds > cutoff_seconds
            )
            if not eligible:
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="kept",
                        reason=f"age {age_seconds / 3600.0:.1f}h <= {older_than_hours:g}h",
                    )
                )
                continue

            if not os.path.lexists(q_path):
                had_refusal = True
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="refused",
                        reason="quarantine payload missing",
                    )
                )
                continue

            try:
                _purge_entry_path(q_path, q_real)
            except (OSError, ValueError) as exc:
                had_refusal = True
                results.append(
                    PurgeItemResult(
                        manifest_id=entry.id,
                        quarantine_path=entry.quarantine_path,
                        original_path=entry.original_path,
                        size_bytes=entry.size_bytes,
                        status="refused",
                        reason=str(exc),
                    )
                )
                continue

            _append_jsonl_fsync(
                manifest_path,
                {
                    "event": "purge",
                    "id": entry.id,
                    "original_path": entry.original_path,
                    "quarantine_path": entry.quarantine_path,
                    "size_bytes": entry.size_bytes,
                    "rule_id": entry.rule_id,
                    "time": current_iso,
                    "older_than_hours": float(older_than_hours),
                },
            )
            _append_jsonl_fsync(
                ledger_path,
                {
                    "when": current_iso,
                    "kind": "purge",
                    "object": entry.original_path,
                    "manifest_id": entry.id,
                    "quarantine_path": entry.quarantine_path,
                    "size": entry.size_bytes,
                    "rule": entry.rule_id,
                    "class": entry.cls,
                    "undo": "none (permanently purged)",
                    "outcome": f"purged ({entry.id})",
                },
            )
            results.append(
                PurgeItemResult(
                    manifest_id=entry.id,
                    quarantine_path=entry.quarantine_path,
                    original_path=entry.original_path,
                    size_bytes=entry.size_bytes,
                    status="purged",
                    reason="purged",
                )
            )

        msg = "completed with refusals" if had_refusal else ""
        return PurgeResult(
            ok=not had_refusal,
            quarantine_dir=quarantine_dir,
            older_than_hours=float(older_than_hours),
            results=tuple(results),
            message=msg,
        )


def format_apply_text(result: ApplyResult) -> str:
    """Render an `ApplyResult` as human-readable dry-run or execution text."""
    mode = "dry-run; no changes made" if result.dry_run else "executed"
    lines: list[str] = [f"sweepsmith apply ({mode})"]

    if result.warnings:
        lines.append("")
        lines.append(f"Warnings ({len(result.warnings)}):")
        for warning in result.warnings:
            lines.append(f"  - {warning}")

    lines.append("")
    if not result.results:
        lines.append("  (none)")
    else:
        for item in result.results:
            if item.status == "would_quarantine":
                lines.append(
                    f"  [would quarantine] {format_bytes(item.size_bytes)} "
                    f"{item.path} -> {item.quarantine_path} "
                    f"(rebuild: {item.rebuild or 'none'})"
                )
            elif item.status == "quarantined":
                lines.append(
                    f"  [quarantined] {format_bytes(item.size_bytes)} "
                    f"{item.path} -> {item.quarantine_path} "
                    f"(id: {item.manifest_id}; restore: sweepsmith restore {item.manifest_id})"
                )
            else:
                lines.append(
                    f"  [skipped] {item.path} ({item.reason})"
                )

    if result.stopped_by_max_gb:
        lines.append("")
        lines.append(
            f"Stopped: max-gb limit reached ({result.max_gb:g} GiB)."
        )

    verb = "would quarantine" if result.dry_run else "quarantined"
    lines.append("")
    lines.append(
        f"Apply summary: {verb} {len(result.moved_items)} item(s) "
        f"({format_bytes(result.moved_bytes)}), "
        f"skipped {len(result.skipped_items)} item(s)."
    )
    return "\n".join(lines) + "\n"


def format_apply_json(result: ApplyResult, *, indent: int = 2) -> str:
    """Render an `ApplyResult` as formatted JSON."""
    return json.dumps(result.to_dict(), indent=indent, sort_keys=False) + "\n"


def format_purge_text(result: PurgeResult) -> str:
    """Render a `PurgeResult` as human-readable text."""
    lines: list[str] = [
        (
            f"sweepsmith purge (older than {result.older_than_hours:g}h; "
            f"dir={result.quarantine_dir})"
        )
    ]
    lines.append("")
    if not result.results:
        lines.append(f"  ({result.message or 'nothing to purge'})")
    else:
        for item in result.results:
            if item.status == "purged":
                lines.append(
                    f"  [purged] {item.manifest_id} {format_bytes(item.size_bytes)} "
                    f"{item.quarantine_path}"
                )
            elif item.status == "kept":
                lines.append(f"  [kept] {item.manifest_id} ({item.reason})")
            elif item.status == "skipped":
                lines.append(f"  [skipped] {item.manifest_id} ({item.reason})")
            else:
                lines.append(f"  [refused] {item.manifest_id} ({item.reason})")

    lines.append("")
    lines.append(
        f"Purge summary: purged {len(result.purged_items)} entry(ies) "
        f"({format_bytes(result.purged_bytes)})."
    )
    return "\n".join(lines) + "\n"


def format_purge_json(result: PurgeResult, *, indent: int = 2) -> str:
    """Render a `PurgeResult` as formatted JSON."""
    return json.dumps(result.to_dict(), indent=indent, sort_keys=False) + "\n"


__all__ = [
    "BYTES_PER_GB",
    "DEFAULT_MAX_GB",
    "DEFAULT_PURGE_HOURS",
    "LEDGER_NAME",
    "LOCK_NAME",
    "MANIFEST_ID_RE",
    "MANIFEST_NAME",
    "QUARANTINE_DIR_NAME",
    "ApplyItemResult",
    "ApplyResult",
    "ManifestEntry",
    "PlanEntry",
    "PlanLoadError",
    "PurgeDisabledError",
    "PurgeItemResult",
    "PurgeResult",
    "QuarantineLockError",
    "RestoreResult",
    "apply_plan",
    "format_apply_json",
    "format_apply_text",
    "format_purge_json",
    "format_purge_text",
    "load_manifest",
    "load_plan_entries",
    "purge_quarantine",
    "quarantine_lock",
    "restore_item",
]
