"""Tests for per-owner totals (`totals_by_owner`) in scan text and JSON reports."""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith import cli
from sweepsmith.model import ActionKind, ActionSpec, Cls, Item, Verdict, make_item_id
from sweepsmith.report import (
    REPORT_CATEGORIES,
    REPORT_CLASSES,
    SCHEMA_VERSION,
    build_report,
    format_json,
    format_text,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MiB = 1024 * 1024


class TestReportTotalsByOwner(helpers.SandboxTestCase):
    def _invoke_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _setup_agent_and_unattributed_sandbox(self) -> tuple[Path, Path]:
        scan_root = self.work_dir / "owner-scan"
        scan_root.mkdir(parents=True, exist_ok=True)

        # 60 MiB stale temp item attributed via machine.toml temp_prefixes -> "agent-a"
        agent_tmp = scan_root / "acme-job-1"
        self.write_sized_file(agent_tmp / "artifact.bin", 60 * MiB, age_days=3)
        self.set_tree_age(agent_tmp, 3)

        # 4 MiB stale Rust build dir with no configured owner -> "unattributed"
        rust_proj = scan_root / "plain-crate"
        self.write_sized_file(rust_proj / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(
            rust_proj / "target" / "debug" / "lib.rlib", 4 * MiB, age_days=10
        )
        self.set_tree_age(rust_proj, 10)

        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text(
            '[temp_prefixes]\n"acme-*" = "agent-a"\n',
            encoding="utf-8",
        )
        return scan_root, machine_file

    def test_checks_1_2_3_5_cli_scan_json_text_and_plan_untouched(self) -> None:
        scan_root, machine_file = self._setup_agent_and_unattributed_sandbox()

        rc_json, out_json, err_json = self._invoke_cli(
            [
                "scan",
                "--root",
                str(scan_root),
                "--machine",
                str(machine_file),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc_json, 0, err_json)
        self.assertEqual(err_json, "")
        payload = json.loads(out_json)

        # Check 5: schema_version and all pre-existing top-level & bucket keys unchanged
        self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(
            list(payload.keys()),
            [
                "schema_version",
                "generated_at",
                "roots",
                "warnings",
                "summary",
                "totals_by_category",
                "totals_by_class",
                "totals_by_owner",
                "report_only",
                "timings_seconds",
                "items",
            ],
        )
        self.assertEqual(
            [
                k
                for k in payload
                if k not in ("totals_by_owner", "report_only", "timings_seconds")
            ],
            [
                "schema_version",
                "generated_at",
                "roots",
                "warnings",
                "summary",
                "totals_by_category",
                "totals_by_class",
                "items",
            ],
        )
        expected_bucket_keys = [
            "count",
            "bytes",
            "candidate_count",
            "candidate_bytes",
            "keep_count",
            "keep_bytes",
        ]
        self.assertEqual(list(payload["totals_by_category"].keys()), list(REPORT_CATEGORIES))
        for bucket in payload["totals_by_category"].values():
            self.assertEqual(list(bucket.keys()), expected_bucket_keys)
        self.assertEqual(list(payload["totals_by_class"].keys()), list(REPORT_CLASSES))
        for bucket in payload["totals_by_class"].values():
            self.assertEqual(list(bucket.keys()), expected_bucket_keys)
        self.assertEqual(
            list(payload["summary"].keys()),
            [
                "total_items",
                "total_bytes",
                "candidate_items",
                "candidate_bytes",
                "keep_items",
                "keep_bytes",
                "unsure_items",
                "not_scanned",
            ],
        )

        # Check 1: totals_by_owner has "agent-a" and "unattributed" with exact counts/bytes
        by_owner = payload["totals_by_owner"]
        self.assertEqual(list(by_owner.keys()), ["agent-a", "unattributed"])
        for bucket in by_owner.values():
            self.assertEqual(list(bucket.keys()), expected_bucket_keys)

        self.assertEqual(
            by_owner["agent-a"],
            {
                "count": 1,
                "bytes": 60 * MiB,
                "candidate_count": 1,
                "candidate_bytes": 60 * MiB,
                "keep_count": 0,
                "keep_bytes": 0,
            },
        )
        self.assertEqual(
            by_owner["unattributed"],
            {
                "count": 1,
                "bytes": 4 * MiB,
                "candidate_count": 1,
                "candidate_bytes": 4 * MiB,
                "keep_count": 0,
                "keep_bytes": 0,
            },
        )

        # Check 2: sum of totals_by_owner[*].bytes equals summary.total_bytes
        self.assertEqual(
            sum(b["bytes"] for b in by_owner.values()),
            payload["summary"]["total_bytes"],
        )
        self.assertEqual(
            sum(b["count"] for b in by_owner.values()),
            payload["summary"]["total_items"],
        )
        self.assertEqual(
            sum(b["candidate_bytes"] for b in by_owner.values()),
            payload["summary"]["candidate_bytes"],
        )

        # Check 3: text output has "Totals by owner:" after "Totals by class:" with both names
        rc_text, out_text, err_text = self._invoke_cli(
            [
                "scan",
                "--root",
                str(scan_root),
                "--machine",
                str(machine_file),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
            ]
        )
        self.assertEqual(rc_text, 0, err_text)
        idx_cls = out_text.index("Totals by class:")
        idx_owner = out_text.index("Totals by owner:")
        idx_items = out_text.index("Items (")
        self.assertLess(idx_cls, idx_owner)
        self.assertLess(idx_owner, idx_items)

        owner_block = out_text[idx_owner:idx_items].strip().splitlines()
        self.assertEqual(owner_block[0], "Totals by owner:")
        self.assertEqual(len(owner_block), 3)
        self.assertIn("agent-a", owner_block[1])
        self.assertIn("60.00 MiB", owner_block[1])
        self.assertIn("items=1", owner_block[1])
        self.assertIn("candidates=1", owner_block[1])
        self.assertIn("unattributed", owner_block[2])
        self.assertIn("4.00 MiB", owner_block[2])

        # Plan command JSON schema remains untouched
        rc_plan, out_plan, err_plan = self._invoke_cli(
            [
                "plan",
                "--root",
                str(scan_root),
                "--machine",
                str(machine_file),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc_plan, 0, err_plan)
        plan_payload = json.loads(out_plan)
        self.assertEqual(
            list(plan_payload.keys()),
            ["schema_version", "generated_at", "plan", "total_bytes", "total_items"],
        )
        self.assertNotIn("totals_by_owner", plan_payload)

    def test_empty_scan_does_not_preseed_owners_and_prints_none(self) -> None:
        empty_root = self.work_dir / "empty-root"
        empty_root.mkdir()

        report = build_report((), roots=(empty_root,), generated_at="2026-11-22T00:00:00Z")
        self.assertEqual(report.totals_by_owner, {})

        payload = json.loads(format_json(report))
        self.assertEqual(payload["totals_by_owner"], {})
        self.assertEqual(
            sum(b["bytes"] for b in payload["totals_by_owner"].values()),
            payload["summary"]["total_bytes"],
        )

        text = format_text(report)
        self.assertIn("Totals by owner:\n  (none)\n\nItems (0):", text)

    def test_sorting_by_candidate_bytes_desc_then_name_and_blank_owners(self) -> None:
        def make_item(
            name: str,
            *,
            size_bytes: int,
            owner: str | None,
            verdict: Verdict,
        ) -> Item:
            return Item(
                id=make_item_id("fs", "temp", f"/tmp/{name}"),
                provider="fs",
                kind="temp",
                path=f"/tmp/{name}",
                size_bytes=size_bytes,
                age_days=5.0,
                owner=owner,
                cls=Cls.REGENERABLE,
                verdict=verdict,
                reason="stale" if verdict == Verdict.CANDIDATE else "recent",
                action=ActionSpec(ActionKind.RMTREE),
                undo="",
                category="temp",
            )

        items = [
            # Tie at 50 MiB candidate_bytes: "job j-2" vs "agent-b" -> "agent-b" first
            make_item("i1", size_bytes=50 * MiB, owner="job j-2", verdict=Verdict.CANDIDATE),
            make_item("i2", size_bytes=50 * MiB, owner="agent-b", verdict=Verdict.CANDIDATE),
            # Highest candidate_bytes (80 MiB) despite padded whitespace -> "worktree wt-1"
            make_item("i3", size_bytes=80 * MiB, owner="  worktree wt-1  ", verdict=Verdict.CANDIDATE),
            # Large kept item (200 MiB total, 0 candidate_bytes) -> ranked after >0 candidate_bytes
            make_item("i4", size_bytes=200 * MiB, owner="agent-keep", verdict=Verdict.KEEP),
            # Blank/None/whitespace owners all accumulate under "unattributed" (10 MiB cand + 5 MiB keep)
            make_item("i5", size_bytes=6 * MiB, owner=None, verdict=Verdict.CANDIDATE),
            make_item("i6", size_bytes=4 * MiB, owner="", verdict=Verdict.CANDIDATE),
            make_item("i7", size_bytes=5 * MiB, owner="   \t  ", verdict=Verdict.KEEP),
        ]

        report = build_report(items, roots=("/tmp",), generated_at="2026-11-22T00:00:00Z")
        payload = report.to_dict()
        by_owner = payload["totals_by_owner"]

        self.assertEqual(
            list(by_owner.keys()),
            ["worktree wt-1", "agent-b", "job j-2", "unattributed", "agent-keep"],
        )
        self.assertEqual(
            by_owner["unattributed"],
            {
                "count": 3,
                "bytes": 15 * MiB,
                "candidate_count": 2,
                "candidate_bytes": 10 * MiB,
                "keep_count": 1,
                "keep_bytes": 5 * MiB,
            },
        )
        self.assertEqual(
            by_owner["agent-keep"],
            {
                "count": 1,
                "bytes": 200 * MiB,
                "candidate_count": 0,
                "candidate_bytes": 0,
                "keep_count": 1,
                "keep_bytes": 200 * MiB,
            },
        )
        # Item records themselves preserve original owner values unchanged
        item_owners = {entry["path"]: entry["owner"] for entry in payload["items"]}
        self.assertEqual(item_owners["/tmp/i3"], "  worktree wt-1  ")
        self.assertIsNone(item_owners["/tmp/i5"])
        self.assertEqual(item_owners["/tmp/i6"], "")
        self.assertEqual(item_owners["/tmp/i7"], "   \t  ")

        # Sum invariants across all buckets
        self.assertEqual(
            sum(b["bytes"] for b in by_owner.values()),
            payload["summary"]["total_bytes"],
        )
        self.assertEqual(
            sum(b["keep_bytes"] for b in by_owner.values()),
            payload["summary"]["keep_bytes"],
        )
        self.assertEqual(
            sum(b["candidate_bytes"] for b in by_owner.values()),
            payload["summary"]["candidate_bytes"],
        )

    def test_docs_report_documents_totals_by_owner_and_unattributed(self) -> None:
        doc_path = REPO_ROOT / "docs" / "REPORT.md"
        doc_text = doc_path.read_text(encoding="utf-8")
        self.assertIn("`totals_by_owner`", doc_text)
        self.assertIn("unattributed", doc_text)


if __name__ == "__main__":
    unittest.main()
