"""Daily category history, growth reporting, and 24-hour free-space alarm logic."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from sweepsmith.config import MachineConfig
from sweepsmith.report import format_bytes
from sweepsmith.run import Runner, RunResult, run_notify
from sweepsmith.statefiles import make_private_dir, open_private
from sweepsmith.trashinfo import (
    BYTES_PER_GB,
    TrashReport,
    format_gb_value,
    measure_trash,
)

HISTORY_SCHEMA_VERSION = 1

HISTORY_CATEGORIES: tuple[str, ...] = (
    "docker",
    "models",
    "caches",
    "deps/build",
    "worktrees",
    "temp",
    "logs",
    "trash",
    "other",
)

_STAMP_RE = re.compile(r"(\d{8}T\d{6}Z)")
_BASELINE_MIN_AGE = timedelta(hours=12)
_BASELINE_TARGET_AGE = timedelta(hours=24)
_BASELINE_MAX_AGE = timedelta(hours=36)


@dataclass(frozen=True)
class SnapshotRecord:
    """Normalized view of one saved scan JSON snapshot."""

    path: Path
    timestamp: datetime
    date: date
    categories: dict[str, int | None]
    total_bytes: int
    free_bytes: int | None
    owner_bytes_by_category: dict[str, dict[str, int]]


@dataclass(frozen=True)
class DailyRow:
    """One calendar day row in the history report."""

    date: str
    measured: bool
    status: str
    categories: dict[str, int | None]
    total_bytes: int | None
    free_bytes: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "date": self.date,
            "measured": self.measured,
            "status": self.status,
            "categories": dict(self.categories),
            "total_bytes": self.total_bytes,
            "free_bytes": self.free_bytes,
        }


@dataclass(frozen=True)
class HistoryReport:
    """Multi-day category history, growth summary, and Trash size report."""

    schema_version: int
    days: int
    start_date: str
    end_date: str
    rows: tuple[DailyRow, ...]
    category_growth: dict[str, int | None]
    total_growth_bytes: int | None
    trash: TrashReport
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "days": self.days,
            "start_date": self.start_date,
            "end_date": self.end_date,
            "rows": [row.to_dict() for row in self.rows],
            "category_growth": dict(self.category_growth),
            "total_growth_bytes": self.total_growth_bytes,
            "trash": self.trash.to_dict(),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CategoryGrowth:
    """Positive category growth and most likely owner over the alarm window."""

    category: str
    growth_bytes: int
    start_bytes: int
    end_bytes: int
    likely_owner: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "growth_bytes": self.growth_bytes,
            "start_bytes": self.start_bytes,
            "end_bytes": self.end_bytes,
            "likely_owner": self.likely_owner,
        }


@dataclass(frozen=True)
class AlarmReport:
    """Result of evaluating the 24-hour free-space loss alarm."""

    schema_version: int
    alarm_date: str
    checked_at: str
    limit_gb: float
    limit_bytes: int
    baseline_free_bytes: int | None
    current_free_bytes: int | None
    free_lost_bytes: int | None
    triggered: bool
    notified: bool
    suppressed: bool
    top_categories: tuple[CategoryGrowth, ...] = ()
    message: str = ""
    reason: str = ""
    warnings: tuple[str, ...] = field(default=())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "alarm_date": self.alarm_date,
            "checked_at": self.checked_at,
            "limit_gb": self.limit_gb,
            "limit_bytes": self.limit_bytes,
            "baseline_free_bytes": self.baseline_free_bytes,
            "current_free_bytes": self.current_free_bytes,
            "free_lost_bytes": self.free_lost_bytes,
            "triggered": self.triggered,
            "notified": self.notified,
            "suppressed": self.suppressed,
            "top_categories": [c.to_dict() for c in self.top_categories],
            "message": self.message,
            "reason": self.reason,
            "warnings": list(self.warnings),
        }


def parse_utc_timestamp(raw: str) -> datetime | None:
    """Parse an ISO-8601 timestamp string and normalize it to UTC."""
    text = raw.strip()
    if not text:
        return None
    normalized = f"{text[:-1]}+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _timestamp_from_filename(path: Path) -> datetime | None:
    match = _STAMP_RE.search(path.stem)
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _as_non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value >= 0 else None


def _extract_free_bytes(data: Mapping[str, Any]) -> int | None:
    top = _as_non_negative_int(data.get("free_bytes"))
    if top is not None:
        return top
    disk = data.get("disk")
    if isinstance(disk, Mapping):
        nested = _as_non_negative_int(disk.get("free_bytes"))
        if nested is not None:
            return nested
    summary = data.get("summary")
    if isinstance(summary, Mapping):
        nested_sum = _as_non_negative_int(summary.get("free_bytes"))
        if nested_sum is not None:
            return nested_sum
    return None


def _extract_snapshot_categories(
    data: Mapping[str, Any],
) -> tuple[dict[str, int | None], dict[str, dict[str, int]]]:
    item_totals: dict[str, int] = {}
    owner_bytes: dict[str, dict[str, int]] = {}
    raw_items = data.get("items")
    if isinstance(raw_items, list):
        for entry in raw_items:
            if not isinstance(entry, Mapping):
                continue
            size_val = _as_non_negative_int(entry.get("size_bytes"))
            if size_val is None:
                continue
            raw_cat = entry.get("category")
            cat = raw_cat if isinstance(raw_cat, str) and raw_cat in HISTORY_CATEGORIES else "other"
            item_totals[cat] = item_totals.get(cat, 0) + size_val
            owner = entry.get("owner")
            if isinstance(owner, str) and owner.strip():
                by_owner = owner_bytes.setdefault(cat, {})
                owner_key = owner.strip()
                by_owner[owner_key] = by_owner.get(owner_key, 0) + size_val

    totals_by_cat = data.get("totals_by_category")
    categories: dict[str, int | None] = {}
    if isinstance(totals_by_cat, Mapping):
        for cat in HISTORY_CATEGORIES:
            bucket = totals_by_cat.get(cat)
            if isinstance(bucket, Mapping):
                bucket_bytes = _as_non_negative_int(bucket.get("bytes"))
                if bucket_bytes is not None:
                    categories[cat] = bucket_bytes
                    continue
            if cat == "trash":
                trash_top = _as_non_negative_int(data.get("trash_bytes"))
                if trash_top is not None:
                    categories[cat] = trash_top
                elif isinstance(data.get("trash"), Mapping):
                    categories[cat] = _as_non_negative_int(data["trash"].get("size_bytes"))
                elif cat in item_totals:
                    categories[cat] = item_totals[cat]
                else:
                    categories[cat] = None
            else:
                categories[cat] = item_totals.get(cat, 0)
    else:
        for cat in HISTORY_CATEGORIES:
            if cat == "trash":
                trash_top = _as_non_negative_int(data.get("trash_bytes"))
                categories[cat] = trash_top if trash_top is not None else item_totals.get(cat)
            else:
                categories[cat] = item_totals.get(cat, 0)

    return categories, owner_bytes


def load_snapshots(
    scans_dir: Path,
    *,
    warnings: list[str] | None = None,
) -> list[SnapshotRecord]:
    """Read all valid scan JSON snapshots from scans_dir in chronological order."""
    if not scans_dir.exists():
        return []
    if not scans_dir.is_dir():
        if warnings is not None:
            warnings.append(f"scans path is not a directory: {scans_dir}")
        return []

    records: list[SnapshotRecord] = []
    for path in sorted(scans_dir.glob("*.json")):
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            if warnings is not None:
                warnings.append(f"ignoring unreadable/invalid snapshot {path.name}: {exc}")
            continue
        if not isinstance(payload, dict):
            if warnings is not None:
                warnings.append(f"ignoring snapshot {path.name}: root must be an object")
            continue

        ts = parse_utc_timestamp(str(payload.get("generated_at", "")))
        if ts is None:
            ts = _timestamp_from_filename(path)
        if ts is None:
            if warnings is not None:
                warnings.append(f"ignoring snapshot {path.name}: missing valid timestamp")
            continue

        categories, owner_bytes = _extract_snapshot_categories(payload)
        summary = payload.get("summary")
        total_bytes: int | None = None
        if isinstance(summary, Mapping):
            total_bytes = _as_non_negative_int(summary.get("total_bytes"))
        if total_bytes is None:
            total_bytes = sum(val for val in categories.values() if val is not None)

        records.append(
            SnapshotRecord(
                path=path,
                timestamp=ts,
                date=ts.date(),
                categories=categories,
                total_bytes=total_bytes,
                free_bytes=_extract_free_bytes(payload),
                owner_bytes_by_category=owner_bytes,
            )
        )

    records.sort(key=lambda rec: (rec.timestamp, rec.path.name))
    return records


def format_signed_bytes(delta_bytes: int) -> str:
    """Format a signed byte delta with +/- prefix."""
    if delta_bytes == 0:
        return "0 B"
    prefix = "+" if delta_bytes > 0 else "-"
    return f"{prefix}{format_bytes(abs(delta_bytes))}"


def build_history_report(
    scans_dir: Path,
    *,
    days: int = 7,
    end_date: date | None = None,
    trash_report: TrashReport | None = None,
    warnings: Sequence[str] = (),
) -> HistoryReport:
    """Build a N-day category history and growth report from saved snapshots."""
    effective_days = max(1, int(days))
    warn_list = list(warnings)
    snapshots = load_snapshots(scans_dir, warnings=warn_list)

    latest_by_day: dict[date, SnapshotRecord] = {}
    for snap in snapshots:
        latest_by_day[snap.date] = snap

    if end_date is not None:
        anchor_date = end_date
    elif latest_by_day:
        anchor_date = max(latest_by_day.keys())
    else:
        anchor_date = datetime.now(UTC).date()

    date_window = [
        anchor_date - timedelta(days=offset)
        for offset in range(effective_days - 1, -1, -1)
    ]

    rows: list[DailyRow] = []
    for day in date_window:
        snap = latest_by_day.get(day)
        if snap is None:
            rows.append(
                DailyRow(
                    date=day.isoformat(),
                    measured=False,
                    status="not measured",
                    categories={cat: None for cat in HISTORY_CATEGORIES},
                    total_bytes=None,
                    free_bytes=None,
                )
            )
        else:
            rows.append(
                DailyRow(
                    date=day.isoformat(),
                    measured=True,
                    status="measured",
                    categories=dict(snap.categories),
                    total_bytes=snap.total_bytes,
                    free_bytes=snap.free_bytes,
                )
            )

    category_growth: dict[str, int | None] = {}
    for cat in HISTORY_CATEGORIES:
        values = [
            row.categories[cat]
            for row in rows
            if row.measured and row.categories.get(cat) is not None
        ]
        if len(values) >= 2:
            assert values[0] is not None and values[-1] is not None
            category_growth[cat] = values[-1] - values[0]
        else:
            category_growth[cat] = None

    total_values = [
        row.total_bytes
        for row in rows
        if row.measured and row.total_bytes is not None
    ]
    total_growth = (
        total_values[-1] - total_values[0] if len(total_values) >= 2 else None
    )

    resolved_trash = trash_report if trash_report is not None else measure_trash()
    return HistoryReport(
        schema_version=HISTORY_SCHEMA_VERSION,
        days=effective_days,
        start_date=date_window[0].isoformat(),
        end_date=date_window[-1].isoformat(),
        rows=tuple(rows),
        category_growth=category_growth,
        total_growth_bytes=total_growth,
        trash=resolved_trash,
        warnings=tuple(warn_list),
    )


def format_history_json(report: HistoryReport, *, indent: int = 2) -> str:
    """Render HistoryReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent, sort_keys=False) + "\n"


def format_history_text(report: HistoryReport) -> str:
    """Render HistoryReport as a human-readable daily table, growth summary, and Trash row."""
    lines: list[str] = [
        f"sweepsmith history ({report.days}d: {report.start_date} .. {report.end_date})",
    ]
    if report.warnings:
        lines.append("")
        lines.append(f"Warnings ({len(report.warnings)}):")
        for warning in report.warnings:
            lines.append(f"  - {warning}")

    lines.append("")
    lines.append("Daily totals by category:")
    header_cols = ["Date      ", *(f"{cat:<11}" for cat in HISTORY_CATEGORIES), "total      ", "free"]
    lines.append("  " + " ".join(header_cols))
    for row in report.rows:
        if not row.measured:
            lines.append(f"  {row.date}  not measured")
            continue
        cat_cells = [
            f"{format_bytes(row.categories[cat]):<11}"
            if row.categories.get(cat) is not None
            else f"{'not measured':<11}"
            for cat in HISTORY_CATEGORIES
        ]
        total_cell = (
            f"{format_bytes(row.total_bytes):<11}"
            if row.total_bytes is not None
            else f"{'not measured':<11}"
        )
        free_cell = format_bytes(row.free_bytes) if row.free_bytes is not None else "n/a"
        lines.append("  " + " ".join([row.date, *cat_cells, total_cell, free_cell]))

    measured_rows = [row for row in report.rows if row.measured]
    lines.append("")
    lines.append("Category growth:")
    for cat in HISTORY_CATEGORIES:
        growth = report.category_growth.get(cat)
        values = [
            row.categories[cat]
            for row in measured_rows
            if row.categories.get(cat) is not None
        ]
        if not values:
            lines.append(f"  {cat:<12} not measured")
        elif growth is None:
            lines.append(f"  {cat:<12} latest={format_bytes(values[-1]):<12} growth=not measured")
        else:
            lines.append(
                f"  {cat:<12} start={format_bytes(values[0]):<12} "
                f"end={format_bytes(values[-1]):<12} growth={format_signed_bytes(growth)}"
            )

    if report.total_growth_bytes is not None and measured_rows:
        lines.append(
            f"  {'total':<12} growth={format_signed_bytes(report.total_growth_bytes)}"
        )

    lines.append("")
    lines.append("Trash:")
    lines.append(f"  {report.trash.status_line}")

    return "\n".join(lines) + "\n"


def measure_df_free_bytes(runner: Runner, path: Path) -> tuple[int | None, str | None]:
    """Measure available disk space in bytes via allowlisted `df -kP`."""
    res = runner.run(["df", "-kP", os.fspath(path)])
    if not res.ok:
        return None, res.reason or "df failed"

    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if len(lines) < 2:
        return None, "unexpected df output"

    parts = lines[-1].split()
    if len(parts) < 4:
        return None, "cannot parse df available column"
    try:
        avail_kb = int(parts[3])
    except ValueError:
        return None, f"invalid df available blocks: {parts[3]!r}"
    if avail_kb < 0:
        return None, f"negative df available blocks: {avail_kb}"
    return avail_kb * 1024, None


def _select_24h_baseline_entry(
    entries: Sequence[tuple[datetime, Any]],
    *,
    reference_ts: datetime,
) -> tuple[datetime, Any] | None:
    target_ts = reference_ts - _BASELINE_TARGET_AGE
    candidates: list[tuple[float, datetime, Any]] = []
    for ts, payload in entries:
        age = reference_ts - ts
        if _BASELINE_MIN_AGE <= age <= _BASELINE_MAX_AGE:
            candidates.append((abs((ts - target_ts).total_seconds()), ts, payload))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], -item[1].timestamp()))
    _, chosen_ts, chosen_payload = candidates[0]
    return chosen_ts, chosen_payload


def _load_free_space_log(
    log_path: Path,
    *,
    warnings: list[str],
) -> list[tuple[datetime, int]]:
    if not log_path.exists():
        return []
    entries: list[tuple[datetime, int]] = []
    try:
        raw_lines = log_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        warnings.append(f"failed to read free space log {log_path}: {exc}")
        return []
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        ts = parse_utc_timestamp(str(row.get("ts", "")))
        free_val = _as_non_negative_int(row.get("free_bytes"))
        if ts is not None and free_val is not None:
            entries.append((ts, free_val))
    entries.sort(key=lambda item: item[0])
    return entries


def _append_free_space_log(
    log_path: Path,
    *,
    ts: datetime,
    free_bytes: int,
    warnings: list[str],
) -> None:
    try:
        make_private_dir(log_path.parent)
        entry = json.dumps(
            {"ts": ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "free_bytes": free_bytes}
        )
        with open_private(log_path, "a") as fh:
            fh.write(entry + "\n")
    except OSError as exc:
        warnings.append(f"failed to record free space sample {log_path}: {exc}")


def _likely_owner_for_category(
    cat: str,
    *,
    latest: SnapshotRecord,
    baseline: SnapshotRecord,
) -> str | None:
    latest_owners = latest.owner_bytes_by_category.get(cat, {})
    if not latest_owners:
        return None
    baseline_owners = baseline.owner_bytes_by_category.get(cat, {})

    positive_deltas: list[tuple[int, int, str]] = []
    for owner, end_bytes in latest_owners.items():
        delta = end_bytes - baseline_owners.get(owner, 0)
        if delta > 0:
            positive_deltas.append((delta, end_bytes, owner))
    if positive_deltas:
        positive_deltas.sort(key=lambda item: (-item[0], -item[1], item[2]))
        return positive_deltas[0][2]

    ranked = sorted(latest_owners.items(), key=lambda item: (-item[1], item[0]))
    return ranked[0][0] if ranked else None


def _compute_top_growing_categories(
    latest: SnapshotRecord | None,
    baseline: SnapshotRecord | None,
    *,
    limit: int = 3,
) -> tuple[CategoryGrowth, ...]:
    if latest is None or baseline is None:
        return ()
    growing: list[CategoryGrowth] = []
    for cat in HISTORY_CATEGORIES:
        start_val = baseline.categories.get(cat)
        end_val = latest.categories.get(cat)
        if start_val is None or end_val is None:
            continue
        delta = end_val - start_val
        if delta > 0:
            growing.append(
                CategoryGrowth(
                    category=cat,
                    growth_bytes=delta,
                    start_bytes=start_val,
                    end_bytes=end_val,
                    likely_owner=_likely_owner_for_category(cat, latest=latest, baseline=baseline),
                )
            )
    growing.sort(key=lambda item: (-item.growth_bytes, HISTORY_CATEGORIES.index(item.category)))
    return tuple(growing[:limit])


def _read_alarm_state(state_file: Path, *, warnings: list[str]) -> dict[str, Any]:
    if not state_file.exists():
        return {}
    try:
        payload = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"failed to read alarm state {state_file}: {exc}")
        return {}
    return payload if isinstance(payload, dict) else {}


def _write_alarm_state(
    state_file: Path,
    payload: Mapping[str, Any],
    *,
    warnings: list[str],
) -> None:
    try:
        make_private_dir(state_file.parent)
        with open_private(state_file, "w") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
    except OSError as exc:
        warnings.append(f"failed to write alarm state {state_file}: {exc}")


def evaluate_alarm(
    *,
    state_dir: Path,
    machine: MachineConfig,
    runner: Runner | None = None,
    limit_gb: float | None = None,
    current_free_bytes: int | None = None,
    disk_path: Path | None = None,
    now: datetime | None = None,
    env: Mapping[str, str] | None = None,
    notify_fn: Callable[..., RunResult] = run_notify,
    warnings: Sequence[str] = (),
) -> AlarmReport:
    """Check 24h free-space loss, rank top 3 growing categories, and notify once per day."""
    warn_list = list(warnings)
    effective_limit_gb = (
        float(limit_gb)
        if limit_gb is not None and limit_gb > 0
        else float(machine.alarm_gb)
    )
    limit_bytes = round(effective_limit_gb * BYTES_PER_GB)

    scans_dir = state_dir / "scans"
    snapshots = load_snapshots(scans_dir, warnings=warn_list)
    active_runner = runner if runner is not None else Runner()
    target_disk_path = disk_path if disk_path is not None else state_dir

    if now is not None:
        cutoff = now.astimezone(UTC)
        eligible_snapshots = [snap for snap in snapshots if snap.timestamp <= cutoff]
    else:
        eligible_snapshots = snapshots

    latest_snap: SnapshotRecord | None = eligible_snapshots[-1] if eligible_snapshots else None
    baseline_snap: SnapshotRecord | None = None
    baseline_free: int | None = None
    latest_free: int | None = None

    if (
        current_free_bytes is None
        and latest_snap is not None
        and latest_snap.free_bytes is not None
    ):
        alarm_ts = now.astimezone(UTC) if now is not None else latest_snap.timestamp
        latest_free = latest_snap.free_bytes
        snap_free_entries = [
            (snap.timestamp, snap)
            for snap in eligible_snapshots[:-1]
            if snap.free_bytes is not None
        ]
        matched = _select_24h_baseline_entry(snap_free_entries, reference_ts=alarm_ts)
        if matched is not None:
            baseline_snap = matched[1]
            baseline_free = baseline_snap.free_bytes
    else:
        alarm_ts = now.astimezone(UTC) if now is not None else datetime.now(UTC)
        if current_free_bytes is not None:
            latest_free = max(0, int(current_free_bytes))
        else:
            measured_free, df_err = measure_df_free_bytes(active_runner, target_disk_path)
            if df_err is not None:
                warn_list.append(df_err)
            latest_free = measured_free

        snap_entries = [(snap.timestamp, snap) for snap in eligible_snapshots]
        matched_snap = _select_24h_baseline_entry(snap_entries, reference_ts=alarm_ts)
        if matched_snap is not None:
            baseline_snap = matched_snap[1]
            baseline_free = baseline_snap.free_bytes

        free_log = state_dir / "free_space.jsonl"
        log_entries = _load_free_space_log(free_log, warnings=warn_list)
        if baseline_free is None:
            matched_log = _select_24h_baseline_entry(log_entries, reference_ts=alarm_ts)
            if matched_log is not None:
                baseline_free = matched_log[1]
        if latest_free is not None:
            _append_free_space_log(
                free_log,
                ts=alarm_ts,
                free_bytes=latest_free,
                warnings=warn_list,
            )

    if baseline_snap is None and latest_snap is not None:
        matched_cat_snap = _select_24h_baseline_entry(
            [(snap.timestamp, snap) for snap in eligible_snapshots if snap is not latest_snap],
            reference_ts=alarm_ts,
        )
        if matched_cat_snap is not None:
            baseline_snap = matched_cat_snap[1]

    alarm_date = alarm_ts.astimezone(UTC).date().isoformat()
    checked_at = alarm_ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    if latest_free is None or baseline_free is None:
        return AlarmReport(
            schema_version=HISTORY_SCHEMA_VERSION,
            alarm_date=alarm_date,
            checked_at=checked_at,
            limit_gb=effective_limit_gb,
            limit_bytes=limit_bytes,
            baseline_free_bytes=baseline_free,
            current_free_bytes=latest_free,
            free_lost_bytes=None,
            triggered=False,
            notified=False,
            suppressed=False,
            reason="no 24h free-space baseline available",
            warnings=tuple(warn_list),
        )

    free_lost_bytes = baseline_free - latest_free
    top_categories = _compute_top_growing_categories(latest_snap, baseline_snap, limit=3)

    if free_lost_bytes <= limit_bytes:
        return AlarmReport(
            schema_version=HISTORY_SCHEMA_VERSION,
            alarm_date=alarm_date,
            checked_at=checked_at,
            limit_gb=effective_limit_gb,
            limit_bytes=limit_bytes,
            baseline_free_bytes=baseline_free,
            current_free_bytes=latest_free,
            free_lost_bytes=free_lost_bytes,
            triggered=False,
            notified=False,
            suppressed=False,
            top_categories=top_categories,
            reason="within threshold",
            warnings=tuple(warn_list),
        )

    lost_gb_text = format_gb_value(free_lost_bytes)
    limit_gb_text = f"{effective_limit_gb:g}"
    if top_categories:
        cat_parts = []
        for cat_item in top_categories:
            owner_note = f" (owner: {cat_item.likely_owner})" if cat_item.likely_owner else ""
            cat_parts.append(
                f"{cat_item.category} +{format_gb_value(cat_item.growth_bytes)} GB{owner_note}"
            )
        top_summary = ", ".join(cat_parts)
    else:
        top_summary = "none recorded"

    message = (
        f"sweepsmith alarm ({alarm_date}): free space fell by {lost_gb_text} GB "
        f"in 24h (limit {limit_gb_text} GB); top growing: {top_summary}"
    )

    alarm_state_file = state_dir / "alarm-state.json"
    prev_state = _read_alarm_state(alarm_state_file, warnings=warn_list)
    if prev_state.get("last_alarm_date") == alarm_date:
        return AlarmReport(
            schema_version=HISTORY_SCHEMA_VERSION,
            alarm_date=alarm_date,
            checked_at=checked_at,
            limit_gb=effective_limit_gb,
            limit_bytes=limit_bytes,
            baseline_free_bytes=baseline_free,
            current_free_bytes=latest_free,
            free_lost_bytes=free_lost_bytes,
            triggered=True,
            notified=False,
            suppressed=True,
            top_categories=top_categories,
            message=message,
            reason=f"already notified on {alarm_date}",
            warnings=tuple(warn_list),
        )

    notified = False
    reason = "threshold exceeded"
    state_payload = {
        "last_alarm_date": alarm_date,
        "last_alarm_at": checked_at,
        "free_lost_bytes": free_lost_bytes,
        "limit_bytes": limit_bytes,
        "top_categories": [c.to_dict() for c in top_categories],
    }

    if machine.notify_cmd:
        notify_env = dict(os.environ if env is None else env)
        notify_env.update(
            {
                "SWEEPSMITH_ALARM_DATE": alarm_date,
                "SWEEPSMITH_ALARM_LOST_GB": lost_gb_text,
                "SWEEPSMITH_ALARM_LIMIT_GB": limit_gb_text,
                "SWEEPSMITH_ALARM_TOP_CATEGORIES": ",".join(c.category for c in top_categories),
                "SWEEPSMITH_ALARM_MESSAGE": message,
            }
        )
        notify_res = notify_fn(
            [*machine.notify_cmd, message],
            stdin_text=message + "\n",
            env=notify_env,
        )
        if notify_res.ok:
            notified = True
            reason = "notified"
            _write_alarm_state(alarm_state_file, state_payload, warnings=warn_list)
        else:
            warn_list.append(f"notify command failed: {notify_res.reason}")
            reason = f"notify failed: {notify_res.reason}"
    else:
        reason = "threshold exceeded (no notify_cmd configured)"
        _write_alarm_state(alarm_state_file, state_payload, warnings=warn_list)

    return AlarmReport(
        schema_version=HISTORY_SCHEMA_VERSION,
        alarm_date=alarm_date,
        checked_at=checked_at,
        limit_gb=effective_limit_gb,
        limit_bytes=limit_bytes,
        baseline_free_bytes=baseline_free,
        current_free_bytes=latest_free,
        free_lost_bytes=free_lost_bytes,
        triggered=True,
        notified=notified,
        suppressed=False,
        top_categories=top_categories,
        message=message,
        reason=reason,
        warnings=tuple(warn_list),
    )


def format_alarm_json(report: AlarmReport, *, indent: int = 2) -> str:
    """Render AlarmReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent, sort_keys=False) + "\n"


def format_alarm_text(report: AlarmReport) -> str:
    """Render AlarmReport as concise human-readable text."""
    lines: list[str] = [
        f"sweepsmith alarm ({report.alarm_date}) - {report.checked_at}",
        f"Limit: {report.limit_gb:g} GB ({format_bytes(report.limit_bytes)})",
    ]
    if report.warnings:
        lines.append("Warnings:")
        for warning in report.warnings:
            lines.append(f"  - {warning}")

    if report.free_lost_bytes is None:
        lines.append(f"Status: ok ({report.reason})")
    else:
        lines.append(
            f"24h free-space loss: {format_signed_bytes(report.free_lost_bytes)} "
            f"(baseline={format_bytes(report.baseline_free_bytes or 0)}, "
            f"current={format_bytes(report.current_free_bytes or 0)})"
        )
        lines.append(
            f"Status: triggered={report.triggered}, notified={report.notified}, "
            f"suppressed={report.suppressed} ({report.reason})"
        )

    if report.top_categories:
        lines.append("Top growing categories:")
        for item in report.top_categories:
            owner_part = f" owner={item.likely_owner}" if item.likely_owner else ""
            lines.append(
                f"  - {item.category:<12} {format_signed_bytes(item.growth_bytes)}{owner_part}"
            )

    if report.message:
        lines.append(f"Message: {report.message}")

    return "\n".join(lines) + "\n"


__all__ = [
    "HISTORY_CATEGORIES",
    "HISTORY_SCHEMA_VERSION",
    "AlarmReport",
    "CategoryGrowth",
    "DailyRow",
    "HistoryReport",
    "SnapshotRecord",
    "build_history_report",
    "evaluate_alarm",
    "format_alarm_json",
    "format_alarm_text",
    "format_history_json",
    "format_history_text",
    "format_signed_bytes",
    "load_snapshots",
    "measure_df_free_bytes",
    "parse_utc_timestamp",
]
