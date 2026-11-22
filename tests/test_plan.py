"""Acceptance and unit tests for the read-only `sweepsmith plan` command."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.cli import main as cli_main
from sweepsmith.gitstate import TO_TRASH_KIND, GitActionSpec, GitItem
from sweepsmith.model import ActionKind, ActionSpec, Cls, Item, Verdict, make_item_id
from sweepsmith.providers.processes import CONFIRM_TEXT, ProcessItem
from sweepsmith.report import REPORT_CATEGORIES, build_report, format_json, format_text

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
MiB = 1024 * 1024


class TestPlanCommand(helpers.SandboxTestCase):
    def invoke_cli(
        self, argv: list[str], *, extra_env: dict[str, str] | None = None
    ) -> tuple[int, str, str]:
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            try:
                rc = cli_main(argv)
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 1
        return rc, out.getvalue(), err.getvalue()

    def _make_node_project(
        self, parent: Path, name: str, *, size_bytes: int, age_days: float
    ) -> Path:
        proj = parent / name
        self.write_sized_file(proj / "package.json", 64, age_days=age_days)
        self.write_sized_file(
            proj / "node_modules" / "pkg" / "bundle.bin",
            size_bytes,
            age_days=age_days,
        )
        self.set_tree_age(proj, age_days)
        return proj

    def test_check1_stale_vs_fresh_node_modules_listed_with_action_and_undo(self) -> None:
        scan_root = self.work_dir / "check1"
        stale = self._make_node_project(
            scan_root, "stale-app", size_bytes=55 * MiB, age_days=20
        )
        fresh = self._make_node_project(
            scan_root, "fresh-app", size_bytes=55 * MiB, age_days=1
        )

        rc, out, err = self.invoke_cli(["plan", "--root", str(scan_root)])
        self.assertEqual(rc, 0, err)
        self.assertIn(str(stale / "node_modules"), out)
        self.assertNotIn(str(fresh / "node_modules"), out)
        self.assertNotIn("fresh-app", out)
        self.assertIn("rmtree", out)
        self.assertIn("npm ci", out)
        self.assertIn("1 item", out)
        self.assertIn("no changes were made", out)

    def test_check2_json_output_parses_with_json_tool_and_sums_bytes(self) -> None:
        scan_root = self.work_dir / "check2"
        stale = self._make_node_project(
            scan_root, "stale-app", size_bytes=55 * MiB, age_days=20
        )
        self._make_node_project(
            scan_root, "fresh-app", size_bytes=55 * MiB, age_days=1
        )
        cache_dir = scan_root / ".cache" / "uv"
        self.write_sized_file(cache_dir / "wheels.bin", 62 * MiB, age_days=12)
        self.set_tree_age(scan_root / ".cache", 12)

        rc, out, err = self.invoke_cli(["plan", "--root", str(scan_root), "--json"])
        self.assertEqual(rc, 0, err)

        tool_proc = subprocess.run(
            [sys.executable, "-m", "json.tool"],
            input=out,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tool_proc.returncode, 0, tool_proc.stderr)

        payload = json.loads(out)
        self.assertEqual(
            set(payload.keys()),
            {"schema_version", "generated_at", "plan", "total_bytes", "total_items"},
        )
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["total_items"], 2)
        self.assertEqual(len(payload["plan"]), 2)
        self.assertEqual(
            payload["total_bytes"],
            sum(entry["size_bytes"] for entry in payload["plan"]),
        )
        # Sorted by size_bytes descending: 62 MiB uv cache first, 55 MiB node_modules second
        self.assertEqual(payload["plan"][0]["path"], str(cache_dir))
        self.assertEqual(payload["plan"][1]["path"], str(stale / "node_modules"))

    def test_check3_category_filter_single_and_repeated_union(self) -> None:
        scan_root = self.work_dir / "check3"
        stale_node = self._make_node_project(
            scan_root, "node-app", size_bytes=55 * MiB, age_days=20
        )
        uv_cache = scan_root / ".cache" / "uv"
        self.write_sized_file(uv_cache / "archive.bin", 58 * MiB, age_days=10)
        self.set_tree_age(scan_root / ".cache", 10)

        logs_dir = scan_root / "logs"
        self.write_sized_file(logs_dir / "agent.out", 12 * MiB, age_days=10)
        self.set_tree_age(logs_dir, 10)

        rc_single, out_single, err_single = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--category", "caches"]
        )
        self.assertEqual(rc_single, 0, err_single)
        self.assertIn(str(uv_cache), out_single)
        self.assertIn("uv cache prune", out_single)
        self.assertNotIn(str(stale_node / "node_modules"), out_single)
        self.assertNotIn(str(logs_dir), out_single)

        rc_union, out_union, err_union = self.invoke_cli(
            [
                "plan",
                "--root",
                str(scan_root),
                "--category",
                "caches",
                "--category",
                "logs",
                "--json",
            ]
        )
        self.assertEqual(rc_union, 0, err_union)
        payload = json.loads(out_union)
        paths = [entry["path"] for entry in payload["plan"]]
        self.assertEqual(paths, [str(uv_cache), str(logs_dir)])
        self.assertEqual(
            [entry["category"] for entry in payload["plan"]],
            ["caches", "logs"],
        )

    def test_check4_min_size_and_min_age_filters_only_tighten_rules(self) -> None:
        scan_root = self.work_dir / "check4"
        self._make_node_project(
            scan_root, "sixty-mb-app", size_bytes=60 * MiB, age_days=14.5
        )
        # Fresh (2d) and small (10 MiB) items that fail rule thresholds
        self._make_node_project(
            scan_root, "recent-app", size_bytes=60 * MiB, age_days=2
        )
        self._make_node_project(
            scan_root, "small-app", size_bytes=10 * MiB, age_days=20
        )

        rc, out, err = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--min-size-mb", "100"]
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("sixty-mb-app", out)
        self.assertIn("0 items", out)

        rc_age, out_age, err_age = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--min-age-days", "15"]
        )
        self.assertEqual(rc_age, 0, err_age)
        self.assertNotIn("sixty-mb-app", out_age)
        self.assertIn("0 items", out_age)

        # Passing low CLI thresholds must never loosen rule thresholds (recent-app/small-app stay out)
        rc_low, out_low, err_low = self.invoke_cli(
            [
                "plan",
                "--root",
                str(scan_root),
                "--min-size-mb",
                "1",
                "--min-age-days",
                "0",
                "--json",
            ]
        )
        self.assertEqual(rc_low, 0, err_low)
        payload = json.loads(out_low)
        self.assertEqual(payload["total_items"], 1)
        self.assertIn("sixty-mb-app", payload["plan"][0]["path"])

    def test_check5_kept_by_repo_config_or_open_in_lsof_is_absent(self) -> None:
        scan_root = self.work_dir / "check5"
        kept_proj = scan_root / "kept-app"
        self.write_sized_file(kept_proj / "package.json", 64, age_days=20)
        self.write_sized_file(
            kept_proj / "node_modules" / "pkg" / "bundle.bin",
            55 * MiB,
            age_days=20,
        )
        (kept_proj / ".sweepsmith.toml").write_text(
            'keep = ["node_modules"]\n', encoding="utf-8"
        )
        self.set_tree_age(kept_proj, 20)

        open_proj = self._make_node_project(
            scan_root, "open-app", size_bytes=55 * MiB, age_days=20
        )
        open_target = open_proj / "node_modules" / "pkg" / "bundle.bin"

        rc, out, err = self.invoke_cli(
            ["plan", "--root", str(scan_root)],
            extra_env={"FAKE_LSOF_OPEN_PATHS": str(open_target)},
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("kept-app", out)
        self.assertNotIn("open-app", out)
        self.assertIn("0 items", out)

    def test_check6_sandbox_listing_and_mtimes_unchanged_and_no_save_flag(self) -> None:
        scan_root = self.work_dir / "check6"
        self._make_node_project(
            scan_root, "stale-app", size_bytes=55 * MiB, age_days=20
        )
        before = helpers.snapshot_tree(scan_root)

        rc_text, _, err_text = self.invoke_cli(["plan", "--root", str(scan_root)])
        self.assertEqual(rc_text, 0, err_text)
        rc_json, _, err_json = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--json"]
        )
        self.assertEqual(rc_json, 0, err_json)

        after = helpers.snapshot_tree(scan_root)
        self.assertEqual(before, after)
        self.assertEqual(list(self.state_dir.rglob("*")), [])

        rc_save, _, err_save = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--save"]
        )
        self.assertEqual(rc_save, 2)
        self.assertIn("--save", err_save)

    def test_check7_unknown_category_exits_2_naming_valid_categories(self) -> None:
        scan_root = self.work_dir / "check7"
        scan_root.mkdir()
        rc, out, err = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--category", "unknown-cat"]
        )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        for cat in REPORT_CATEGORIES:
            self.assertIn(cat, err)

    def test_check8_scan_output_unchanged_and_plan_help_mentions_no_changes(self) -> None:
        rc_help, out_help, _ = self.invoke_cli(["plan", "--help"])
        self.assertEqual(rc_help, 0)
        self.assertIn("no changes are made", out_help)

        scan_root = self.work_dir / "check8"
        self._make_node_project(
            scan_root, "stale-app", size_bytes=55 * MiB, age_days=20
        )
        self._make_node_project(
            scan_root, "fresh-app", size_bytes=55 * MiB, age_days=1
        )

        from sweepsmith.config import load_machine_config
        from sweepsmith.engine import scan_all
        from sweepsmith.inuse import InUseChecker
        from sweepsmith.model import ScanContext
        from sweepsmith.rules import load_default_rules
        from sweepsmith.run import Runner

        with mock.patch("sweepsmith.engine._monotonic", return_value=100.0):
            rc_scan_json, out_scan_json, err_scan_json = self.invoke_cli(
                ["scan", "--root", str(scan_root), "--json"]
            )
            self.assertEqual(rc_scan_json, 0, err_scan_json)
            parsed_scan = json.loads(out_scan_json)

            rc_scan_text, out_scan_text, err_scan_text = self.invoke_cli(
                ["scan", "--root", str(scan_root)]
            )
            self.assertEqual(rc_scan_text, 0, err_scan_text)

            # Compare against direct report builder using identical items and generated_at
            runner = Runner(env=self.env)
            roots = (scan_root,)
            ctx = ScanContext(
                roots=roots,
                rules=load_default_rules().rules,
                machine=load_machine_config(None, home=self.home),
                runner=runner,
                inuse=InUseChecker(runner, home=self.home, roots=roots),
                now=self.now,
                home=self.home,
                state_dir=self.state_dir,
                env=self.env,
            )
            expected_report = build_report(
                scan_all(ctx),
                roots=roots,
                warnings=ctx.warnings,
                generated_at=parsed_scan["generated_at"],
                timings=ctx.timings,
                not_scanned=len(ctx.not_scanned),
            )
        self.assertEqual(out_scan_json, format_json(expected_report))
        expected_lines = format_text(expected_report).splitlines()
        actual_lines = out_scan_text.splitlines()
        self.assertEqual(actual_lines[1:], expected_lines[1:])

    def test_filter_plan_items_handles_process_command_git_trash_and_path_tiebreak(
        self,
    ) -> None:
        from sweepsmith.commands.plan import (
            filter_plan_items,
            format_plan_json,
            format_plan_text,
        )

        proc_cand = ProcessItem(
            id=make_item_id("processes", "orphan", "4321:Mon"),
            provider="processes",
            kind="orphan",
            path="//process/4321",
            size_bytes=8 * MiB,
            age_days=2.0,
            owner="job j1",
            cls=Cls.UNKNOWN,
            verdict=Verdict.CANDIDATE,
            reason="owner finished",
            action=ActionSpec(
                ActionKind.COMMAND, ("sweepsmith", "stop-process", "--pid", "4321")
            ),
            undo=CONFIRM_TEXT,
            category="other",
        )
        git_cand = GitItem(
            id=make_item_id("git", "worktree", "/wt/old-feature"),
            provider="git",
            kind="worktree",
            path="/wt/old-feature",
            size_bytes=20 * MiB,
            age_days=5.0,
            owner="git",
            cls=Cls.REGENERABLE,
            verdict=Verdict.CANDIDATE,
            reason="merged and clean",
            action=GitActionSpec(kind=TO_TRASH_KIND),
            undo="git worktree add /wt/old-feature feature",
            category=None,  # Must resolve via category_for_kind("worktree") -> "worktrees"
        )
        tie_b = Item(
            id=make_item_id("fs", "deps", "/b/node_modules"),
            provider="fs",
            kind="deps",
            path="/b/node_modules",
            size_bytes=20 * MiB,
            age_days=9.0,
            owner=None,
            cls=Cls.REGENERABLE,
            verdict=Verdict.CANDIDATE,
            reason="stale and unused",
            action=ActionSpec(ActionKind.RMTREE),
            undo="npm ci",
            category="deps/build",
        )
        tie_a = Item(
            id=make_item_id("fs", "deps", "/a/node_modules"),
            provider="fs",
            kind="deps",
            path="/a/node_modules",
            size_bytes=20 * MiB,
            age_days=9.0,
            owner=None,
            cls=Cls.REGENERABLE,
            verdict=Verdict.CANDIDATE,
            reason="stale and unused",
            action=ActionSpec(ActionKind.RMTREE),
            undo="npm ci",
            category="deps/build",
        )
        report_only_cand = Item(
            id=make_item_id("fs", "caches", "/hf/hub"),
            provider="fs",
            kind="caches",
            path="/hf/hub",
            size_bytes=500 * MiB,
            age_days=30.0,
            owner=None,
            cls=Cls.REGENERABLE,
            verdict=Verdict.CANDIDATE,
            reason="report only",
            action=ActionSpec(ActionKind.REPORT),
            undo="hf download",
            category="caches",
        )
        kept_item = Item(
            id=make_item_id("fs", "deps", "/keep/node_modules"),
            provider="fs",
            kind="deps",
            path="/keep/node_modules",
            size_bytes=900 * MiB,
            age_days=30.0,
            owner=None,
            cls=Cls.REGENERABLE,
            verdict=Verdict.KEEP,
            reason="in use",
            action=ActionSpec(ActionKind.RMTREE),
            undo="npm ci",
            category="deps/build",
        )

        planned = filter_plan_items(
            [proc_cand, tie_b, git_cand, tie_a, report_only_cand, kept_item]
        )
        # report_only_cand and kept_item excluded; 20 MiB ties sorted by path (/a, /b, /wt), then 8 MiB
        self.assertEqual(
            [it.path for it in planned],
            ["/a/node_modules", "/b/node_modules", "/wt/old-feature", "//process/4321"],
        )

        # Category filter uses category_for_kind("worktree") == "worktrees", NOT item.to_dict() default "other"
        wt_only = filter_plan_items(
            [proc_cand, git_cand], categories=("worktrees",)
        )
        self.assertEqual([it.path for it in wt_only], ["/wt/old-feature"])

        other_only = filter_plan_items(
            [proc_cand, git_cand], categories=("other",)
        )
        self.assertEqual([it.path for it in other_only], ["//process/4321"])

        text = format_plan_text(planned, generated_at="2026-11-21T18:00:00Z")
        self.assertIn("sweepsmith stop-process --pid 4321", text)
        self.assertIn(TO_TRASH_KIND, text)

        json_doc = json.loads(
            format_plan_json(planned, generated_at="2026-11-21T18:00:00Z")
        )
        by_path = {entry["path"]: entry for entry in json_doc["plan"]}
        self.assertEqual(by_path["/wt/old-feature"]["category"], "worktrees")

    def test_generated_at_matches_iso8601_utc_in_text_and_json(self) -> None:
        iso_utc_re = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
        scan_root = self.work_dir / "generated-at"
        scan_root.mkdir()

        with self.subTest("text"):
            rc_text, out_text, err_text = self.invoke_cli(
                ["plan", "--root", str(scan_root)]
            )
            self.assertEqual(rc_text, 0, err_text)
            header = out_text.splitlines()[0]
            prefix = "sweepsmith plan (dry-run; no changes are made) - "
            self.assertTrue(header.startswith(prefix), header)
            text_ts = header[len(prefix) :]
            self.assertRegex(text_ts, iso_utc_re)

        with self.subTest("json"):
            rc_json, out_json, err_json = self.invoke_cli(
                ["plan", "--root", str(scan_root), "--json"]
            )
            self.assertEqual(rc_json, 0, err_json)
            payload = json.loads(out_json)
            self.assertRegex(payload["generated_at"], iso_utc_re)


if __name__ == "__main__":
    unittest.main()
