"""Text and JSON scan reporting with totals by category, class, and owner."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sweepsmith.detect import normalize_fs_path
from sweepsmith.engine import SYMLINK_OUTSIDE_REASON, category_for_kind
from sweepsmith.model import Cls, Item, Verdict

SCHEMA_VERSION = 1
UNATTRIBUTED_OWNER = "unattributed"

REPORT_CATEGORIES: tuple[str, ...] = (
    "deps/build",
    "caches",
    "temp",
    "logs",
    "worktrees",
    "docker",
    "models",
    "other",
)

REPORT_CLASSES: tuple[str, ...] = (
    str(Cls.REGENERABLE),
    str(Cls.AUTHORED),
    str(Cls.FOREIGN),
    str(Cls.UNKNOWN),
)


@dataclass(frozen=True)
class BucketTotals:
    """Aggregated counts and byte totals for a category, class, or owner."""

    count: int = 0
    bytes: int = 0
    candidate_count: int = 0
    candidate_bytes: int = 0
    keep_count: int = 0
    keep_bytes: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "count": self.count,
            "bytes": self.bytes,
            "candidate_count": self.candidate_count,
            "candidate_bytes": self.candidate_bytes,
            "keep_count": self.keep_count,
            "keep_bytes": self.keep_bytes,
        }


@dataclass(frozen=True)
class ReportOnlyTotals:
    """Aggregated count and byte total for kept report-only items."""

    count: int = 0
    bytes: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "count": self.count,
            "bytes": self.bytes,
        }


@dataclass(frozen=True)
class ScanReport:
    """Structured report produced from a completed scan."""

    schema_version: int
    generated_at: str
    roots: tuple[str, ...]
    warnings: tuple[str, ...]
    items: tuple[Item, ...]
    totals_by_category: dict[str, BucketTotals]
    totals_by_class: dict[str, BucketTotals]
    summary: dict[str, int]
    totals_by_owner: dict[str, BucketTotals] = field(default_factory=dict)
    report_only: ReportOnlyTotals = field(default_factory=ReportOnlyTotals)
    timings_seconds: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "roots": list(self.roots),
            "warnings": list(self.warnings),
            "summary": dict(self.summary),
            "totals_by_category": {
                k: v.to_dict() for k, v in self.totals_by_category.items()
            },
            "totals_by_class": {
                k: v.to_dict() for k, v in self.totals_by_class.items()
            },
            "totals_by_owner": {
                k: v.to_dict() for k, v in self.totals_by_owner.items()
            },
            "report_only": self.report_only.to_dict(),
            "timings_seconds": dict(self.timings_seconds),
            "items": [
                item.to_dict(category=item.category or category_for_kind(item.kind))
                for item in self.items
            ],
        }


def _is_report_only_keep(item: Item) -> bool:
    return (
        item.verdict == Verdict.KEEP
        and not item.reason.startswith("unsure:")
        and "report only" in item.reason.lower()
    )


def _owner_key(owner: str | None) -> str:
    if isinstance(owner, str):
        cleaned = owner.strip()
        if cleaned:
            return cleaned
    return UNATTRIBUTED_OWNER


def _accumulate(buckets: dict[str, list[int]], key: str, item: Item) -> None:
    arr = buckets.setdefault(key, [0, 0, 0, 0, 0, 0])
    arr[0] += 1
    arr[1] += item.size_bytes
    if item.verdict == Verdict.CANDIDATE:
        arr[2] += 1
        arr[3] += item.size_bytes
    else:
        arr[4] += 1
        arr[5] += item.size_bytes


def build_report(
    items: Iterable[Item],
    *,
    roots: Iterable[Path | str],
    warnings: Iterable[str] = (),
    generated_at: str | None = None,
    timings: Mapping[str, float] | None = None,
    not_scanned: int = 0,
) -> ScanReport:
    """Build an immutable ScanReport with category, class, and owner totals."""
    item_tuple = tuple(items)
    ts = generated_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    cat_acc: dict[str, list[int]] = {cat: [0, 0, 0, 0, 0, 0] for cat in REPORT_CATEGORIES}
    cls_acc: dict[str, list[int]] = {cls_name: [0, 0, 0, 0, 0, 0] for cls_name in REPORT_CLASSES}
    owner_acc: dict[str, list[int]] = {}

    total_bytes = 0
    candidate_items = 0
    candidate_bytes = 0
    keep_items = 0
    keep_bytes = 0
    unsure_items = 0
    report_only_count = 0
    report_only_bytes = 0

    for item in item_tuple:
        cat = item.category or category_for_kind(item.kind)
        if cat not in cat_acc:
            cat = "other"
        _accumulate(cat_acc, cat, item)
        _accumulate(cls_acc, str(item.cls), item)
        _accumulate(owner_acc, _owner_key(item.owner), item)

        total_bytes += item.size_bytes
        if item.verdict == Verdict.CANDIDATE:
            candidate_items += 1
            candidate_bytes += item.size_bytes
        else:
            keep_items += 1
            keep_bytes += item.size_bytes
            if item.reason.startswith("unsure:"):
                unsure_items += 1
            elif _is_report_only_keep(item):
                report_only_count += 1
                report_only_bytes += item.size_bytes

    totals_by_category = {
        k: BucketTotals(*v) for k, v in cat_acc.items()
    }
    totals_by_class = {
        k: BucketTotals(*v) for k, v in cls_acc.items()
    }
    unsorted_owners = {
        k: BucketTotals(*v) for k, v in owner_acc.items()
    }
    totals_by_owner = dict(
        sorted(
            unsorted_owners.items(),
            key=lambda kv: (-kv[1].candidate_bytes, kv[0]),
        )
    )
    summary = {
        "total_items": len(item_tuple),
        "total_bytes": total_bytes,
        "candidate_items": candidate_items,
        "candidate_bytes": candidate_bytes,
        "keep_items": keep_items,
        "keep_bytes": keep_bytes,
        "unsure_items": unsure_items,
        "not_scanned": max(0, int(not_scanned)),
    }
    timings_seconds = (
        {str(k): round(max(0.0, float(v)), 3) for k, v in sorted(timings.items())}
        if timings
        else {}
    )

    return ScanReport(
        schema_version=SCHEMA_VERSION,
        generated_at=ts,
        roots=tuple(os.fspath(r) for r in roots),
        warnings=tuple(warnings),
        items=item_tuple,
        totals_by_category=totals_by_category,
        totals_by_class=totals_by_class,
        summary=summary,
        totals_by_owner=totals_by_owner,
        report_only=ReportOnlyTotals(count=report_only_count, bytes=report_only_bytes),
        timings_seconds=timings_seconds,
    )


def format_bytes(size_bytes: int) -> str:
    """Format byte count using binary IEC units (B, KiB, MiB, GiB, TiB)."""
    sign = "-" if size_bytes < 0 else ""
    magnitude = abs(size_bytes)
    if magnitude < 1024:
        return f"{sign}{magnitude} B"
    units = ("KiB", "MiB", "GiB", "TiB")
    value = float(magnitude)
    for unit in units:
        value /= 1024.0
        if round(value, 2) < 1024.0 or unit == units[-1]:
            return f"{sign}{value:.2f} {unit}"
    return f"{sign}{magnitude} B"


def format_json(report: ScanReport, *, indent: int = 2) -> str:
    """Render report as formatted JSON string."""
    return json.dumps(report.to_dict(), indent=indent, sort_keys=False) + "\n"


def format_ndjson(report: ScanReport) -> str:
    """Render report as NDJSON: a meta line, one line per item, then a summary line."""
    data = report.to_dict()
    records: list[dict[str, Any]] = [
        {
            "type": "meta",
            "schema_version": data["schema_version"],
            "generated_at": data["generated_at"],
            "roots": data["roots"],
            "warnings": data["warnings"],
        }
    ]
    records.extend({"type": "item", **item} for item in data["items"])
    records.append(
        {
            "type": "summary",
            "summary": data["summary"],
            "totals_by_category": data["totals_by_category"],
            "totals_by_class": data["totals_by_class"],
        }
    )
    return "".join(
        json.dumps(record, separators=(",", ":"), sort_keys=False) + "\n"
        for record in records
    )


def _split_outside_links(report: ScanReport) -> tuple[list[Item], dict[str, int]]:
    """Separate links that point outside the roots: other items, and link count per root."""
    norm_roots = sorted(
        ((normalize_fs_path(root), root) for root in report.roots),
        key=lambda pair: -len(pair[0]),
    )
    listed: list[Item] = []
    links: dict[str, int] = {}
    for item in report.items:
        if item.reason == SYMLINK_OUTSIDE_REASON:
            norm = normalize_fs_path(item.path)
            owner_root = next(
                (
                    root
                    for norm_root, root in norm_roots
                    if norm == norm_root or norm.startswith(norm_root.rstrip("/") + "/")
                ),
                None,
            )
            if owner_root is not None:
                links[owner_root] = links.get(owner_root, 0) + 1
                continue
        listed.append(item)
    return listed, links


def format_text(report: ScanReport) -> str:
    """Render report as human-readable text showing totals and per-item verdicts."""
    lines: list[str] = [
        f"sweepsmith scan report (schema v{report.schema_version}) - {report.generated_at}",
        f"Roots: {', '.join(report.roots) if report.roots else '(none)'}",
    ]

    if report.warnings:
        lines.append("")
        lines.append(f"Warnings ({len(report.warnings)}):")
        for w in report.warnings:
            lines.append(f"  - {w}")

    s = report.summary
    lines.append("")
    lines.append(
        f"Summary: {s['total_items']} items ({format_bytes(s['total_bytes'])}), "
        f"{s['candidate_items']} candidate ({format_bytes(s['candidate_bytes'])}), "
        f"{s['keep_items']} keep ({format_bytes(s['keep_bytes'])}), "
        f"{s['unsure_items']} unsure"
    )
    lines.append(
        f"Report only: {report.report_only.count} items ({format_bytes(report.report_only.bytes)})"
    )
    if s.get("not_scanned", 0) > 0:
        lines.append(
            f"Not scanned: {s['not_scanned']} path(s) (budget exceeded)"
        )

    lines.append("")
    lines.append("Totals by category:")
    for cat in REPORT_CATEGORIES:
        b = report.totals_by_category[cat]
        lines.append(
            f"  {cat:<12} items={b.count:<4} total={format_bytes(b.bytes):<12} "
            f"candidates={b.candidate_count:<4} ({format_bytes(b.candidate_bytes)})"
        )

    lines.append("")
    lines.append("Totals by class:")
    for cls_name in REPORT_CLASSES:
        b = report.totals_by_class[cls_name]
        lines.append(
            f"  {cls_name:<12} items={b.count:<4} total={format_bytes(b.bytes):<12} "
            f"candidates={b.candidate_count:<4} ({format_bytes(b.candidate_bytes)})"
        )

    lines.append("")
    lines.append("Totals by owner:")
    if not report.totals_by_owner:
        lines.append("  (none)")
    else:
        for owner_name, b in report.totals_by_owner.items():
            lines.append(
                f"  {owner_name:<12} items={b.count:<4} total={format_bytes(b.bytes):<12} "
                f"candidates={b.candidate_count:<4} ({format_bytes(b.candidate_bytes)})"
            )

    lines.append("")
    lines.append(f"Items ({len(report.items)}):")
    if not report.items:
        lines.append("  (none)")
    else:
        listed, outside_links = _split_outside_links(report)
        for item in listed:
            cat = item.category or category_for_kind(item.kind)
            tier_part = f" tier={item.tier}" if item.tier else ""
            activity_part = (
                f" activity={item.activity_days:.1f}d"
                if item.activity_days is not None
                else ""
            )
            owner_part = f" owner={item.owner}" if item.owner else ""
            undo_part = f" undo={item.undo!r}" if item.undo else ""
            lines.append(
                f"  [{item.verdict_label}] {item.cls} {cat} "
                f"{format_bytes(item.size_bytes)} {item.age_days:.1f}d"
                f"{tier_part}{activity_part}{owner_part} "
                f"{item.path}{undo_part}"
            )
        for root, count in sorted(outside_links.items()):
            lines.append(
                f"  [keep ({SYMLINK_OUTSIDE_REASON})] {count} symbolic link(s) under {root} "
                "(--json lists each one)"
            )

    if report.timings_seconds:
        lines.append("")
        lines.append("Provider timings:")
        for prov_name, seconds in report.timings_seconds.items():
            lines.append(f"  {prov_name:<12} {seconds:.3f}s")

    return "\n".join(lines) + "\n"


__all__ = [
    "REPORT_CATEGORIES",
    "REPORT_CLASSES",
    "SCHEMA_VERSION",
    "UNATTRIBUTED_OWNER",
    "BucketTotals",
    "ReportOnlyTotals",
    "ScanReport",
    "build_report",
    "format_bytes",
    "format_json",
    "format_ndjson",
    "format_text",
]
