"""Tests for scan speed: batched parallel du, pruning, budget, timings, and CLI flags."""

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

from sweepsmith import cli
from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ScanContext, Verdict
from sweepsmith.providers.fs import FsProvider, _measure_du_batch
from sweepsmith.rules import load_default_rules
from sweepsmith.run import is_allowed_argv

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"


class TestScanSpeed(helpers.SandboxTestCase):
    def _invoke_cli(
        self,
        argv: list[str],
        *,
        extra_env: dict[str, str] | None = None,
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
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _make_node_project(
        self,
        parent: Path,
        name: str,
        *,
        age_days: float = 10.0,
        file_bytes: int = 128,
    ) -> Path:
        proj = parent / name
        self.write_sized_file(proj / "package.json", 32, age_days=age_days)
        for idx in range(3):
            self.write_sized_file(
                proj / "node_modules" / "pkg" / f"f{idx}.js",
                file_bytes,
                age_days=age_days,
            )
        self.set_tree_age(proj, age_days)
        return proj

    def _make_rust_project(
        self,
        parent: Path,
        name: str,
        *,
        age_days: float = 10.0,
        file_bytes: int = 2048,
    ) -> Path:
        proj = parent / name
        self.write_sized_file(proj / "Cargo.toml", 32, age_days=age_days)
        self.write_sized_file(
            proj / "target" / "debug" / "lib.rlib",
            file_bytes,
            age_days=age_days,
        )
        self.set_tree_age(proj, age_days)
        return proj

    def _make_fs_ctx(
        self,
        *,
        roots: tuple[Path, ...],
        runner: helpers.CountingRunner,
        jobs: int = 3,
        deadline: float | None = None,
    ) -> ScanContext:
        loaded = load_default_rules()
        self.assertEqual(loaded.errors, ())
        return ScanContext(
            roots=roots,
            rules=loaded.rules,
            machine=MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner, home=self.home, roots=roots),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
            jobs=jobs,
            deadline=deadline,
        )

    def test_k1_batched_parallel_du_call_count_and_parity_with_serial(self) -> None:
        sb = self.work_dir / "sb-200"
        sb.mkdir()
        for i in range(200):
            self._make_node_project(sb, f"proj-{i:03d}")
        for i in range(2):
            self._make_rust_project(sb, f"rust-{i:02d}")

        serial_runner = helpers.CountingRunner(timeout=10.0, env=self.env)
        serial_ctx = self._make_fs_ctx(roots=(sb,), runner=serial_runner, jobs=1)
        serial_items = scan_all(serial_ctx, providers=[FsProvider(_serial=True)])
        self.assertEqual(serial_runner.du_calls, 202)
        serial_ids = sorted(it.id for it in serial_items)
        serial_records = sorted(
            (it.id, it.path, it.size_bytes, str(it.verdict), it.reason)
            for it in serial_items
        )

        count_file = self.tmp / "du-count.log"
        rc, out, err = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--json",
            ],
            extra_env={"FAKE_DU_COUNT_FILE": str(count_file)},
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        payload = json.loads(out)

        du_lines = [ln for ln in count_file.read_text(encoding="utf-8").splitlines() if ln]
        self.assertLessEqual(len(du_lines), (200 // 50) + 10)
        self.assertLessEqual(len(du_lines), 6)

        fs_items = [it for it in payload["items"] if it["provider"] == "fs"]
        self.assertEqual(sorted(it["id"] for it in fs_items), serial_ids)
        batched_records = sorted(
            (it["id"], it["path"], it["size_bytes"], it["verdict"], it["reason"])
            for it in fs_items
        )
        self.assertEqual(batched_records, serial_records)

        for jobs_flag in ("1", "4"):
            with self.subTest(jobs=jobs_flag):
                rc_j, out_j, err_j = self._invoke_cli(
                    [
                        "scan",
                        "--root",
                        str(sb),
                        "--home",
                        str(self.home),
                        "--state-dir",
                        str(self.state_dir),
                        "--jobs",
                        jobs_flag,
                        "--json",
                    ]
                )
                self.assertEqual(rc_j, 0, err_j)
                payload_j = json.loads(out_j)
                fs_j = [it for it in payload_j["items"] if it["provider"] == "fs"]
                self.assertEqual(sorted(it["id"] for it in fs_j), serial_ids)

    def test_k2_regression_nested_dist_inside_node_modules_not_reported(self) -> None:
        sb = self.work_dir / "nested-dist"
        proj = sb / "app"
        self.write_sized_file(proj / "package.json", 32, age_days=10)
        self.write_sized_file(proj / "node_modules" / "pkg" / "index.js", 512, age_days=10)
        self.write_sized_file(proj / "node_modules" / "dist" / "out.js", 512, age_days=10)
        self.write_sized_file(
            proj / "node_modules" / "pkg" / "package.json", 32, age_days=10
        )
        self.write_sized_file(
            proj / "node_modules" / "pkg" / "dist" / "out.js", 512, age_days=10
        )
        self.write_sized_file(
            proj / "node_modules" / "sub" / "Cargo.toml", 32, age_days=10
        )
        self.write_sized_file(
            proj / "node_modules" / "sub" / "target" / "a.rlib", 512, age_days=10
        )
        self.write_sized_file(proj / ".git" / "node_modules" / "x.js", 512, age_days=10)
        self.set_tree_age(proj, 10)

        rc, out, err = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        paths = [it["path"] for it in payload["items"]]
        nm_path = str(proj / "node_modules")
        self.assertIn(nm_path, paths)
        for p in paths:
            self.assertFalse(
                p.startswith(nm_path + os.sep),
                f"unexpected item inside node_modules: {p}",
            )
            self.assertNotIn(f"{os.sep}.git{os.sep}", p)

    def test_k3_budget_seconds_partial_scan_exit_0_and_fail_on_partial_exit_5(
        self,
    ) -> None:
        sb = self.work_dir / "budget-sb"
        sb.mkdir()
        for i in range(20):
            self._make_node_project(sb, f"proj-{i:02d}")

        rc_full, out_full, err_full = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc_full, 0, err_full)
        full_payload = json.loads(out_full)
        self.assertEqual(full_payload["summary"]["not_scanned"], 0)

        rc_partial, out_partial, err_partial = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--budget-seconds",
                "0.001",
                "--json",
            ]
        )
        self.assertEqual(rc_partial, 0, err_partial)
        self.assertEqual(err_partial, "")
        partial_payload = json.loads(out_partial)
        self.assertGreater(partial_payload["summary"]["not_scanned"], 0)
        self.assertTrue(
            any("not scanned" in w.lower() for w in partial_payload["warnings"]),
            partial_payload["warnings"],
        )

        rc_fail, out_fail, err_fail = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--budget-seconds",
                "0.001",
                "--fail-on-partial",
                "--json",
            ]
        )
        self.assertEqual(rc_fail, 5)
        fail_payload = json.loads(out_fail)
        self.assertGreater(fail_payload["summary"]["not_scanned"], 0)
        self.assertIn("not scanned", err_fail.lower())
        self.assertNotIn(str(self.tmp), err_fail)

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--budget-seconds",
                "0.001",
                "--fail-on-partial",
                "--json",
            ],
            capture_output=True,
            text=True,
            env={**self.env, "PYTHONPATH": str(SRC_ROOT)},
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc.returncode, 5, proc.stderr)
        sub_payload = json.loads(proc.stdout)
        self.assertGreater(sub_payload["summary"]["not_scanned"], 0)

        rc_generous, out_generous, err_generous = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--budget-seconds",
                "60",
                "--fail-on-partial",
                "--json",
            ]
        )
        self.assertEqual(rc_generous, 0, err_generous)
        self.assertEqual(err_generous, "")
        generous_payload = json.loads(out_generous)
        self.assertEqual(generous_payload["summary"]["not_scanned"], 0)

    def test_k4_invalid_jobs_and_budget_seconds_exit_2(self) -> None:
        scan_root = self.work_dir / "invalid-flags"
        scan_root.mkdir()

        for bad_jobs in ("0", "-1", "abc", "1.5"):
            with self.subTest(flag="jobs", value=bad_jobs):
                out = io.StringIO()
                err = io.StringIO()
                with (
                    mock.patch.dict(os.environ, self.env, clear=True),
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(err),
                    self.assertRaises(SystemExit) as exc_ctx,
                ):
                    cli.main(
                        [
                            "scan",
                            "--root",
                            str(scan_root),
                            "--home",
                            str(self.home),
                            "--state-dir",
                            str(self.state_dir),
                            "--jobs",
                            bad_jobs,
                        ]
                    )
                self.assertEqual(exc_ctx.exception.code, 2)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("--jobs", err.getvalue())

        for bad_budget in ("0", "0.0", "-1", "nan", "NaN", "inf", "-inf", "abc"):
            with self.subTest(flag="budget-seconds", value=bad_budget):
                out = io.StringIO()
                err = io.StringIO()
                with (
                    mock.patch.dict(os.environ, self.env, clear=True),
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(err),
                    self.assertRaises(SystemExit) as exc_ctx,
                ):
                    cli.main(
                        [
                            "scan",
                            "--root",
                            str(scan_root),
                            "--home",
                            str(self.home),
                            "--state-dir",
                            str(self.state_dir),
                            "--budget-seconds",
                            bad_budget,
                        ]
                    )
                self.assertEqual(exc_ctx.exception.code, 2)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("--budget-seconds", err.getvalue())

    def test_k5_partial_du_failure_in_batch_marks_only_failed_item_unsure(self) -> None:
        sb = self.work_dir / "partial-du"
        sb.mkdir()
        projects = [self._make_rust_project(sb, f"crate-{i:02d}") for i in range(5)]
        fail_target = projects[2] / "target"

        rc, out, err = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--json",
            ],
            extra_env={
                "FAKE_DU_FAIL_PATHS": str(fail_target),
                "FAKE_DU_EXIT": "1",
            },
        )
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        by_path = {it["path"]: it for it in payload["items"]}

        failed_item = by_path[str(fail_target)]
        self.assertEqual(failed_item["verdict"], "keep")
        self.assertTrue(failed_item["reason"].startswith("unsure: "), failed_item["reason"])
        self.assertEqual(failed_item["size_bytes"], 0)

        for idx in (0, 1, 3, 4):
            good_item = by_path[str(projects[idx] / "target")]
            self.assertEqual(good_item["verdict"], "candidate")
            self.assertGreater(good_item["size_bytes"], 0)

        # Direct _measure_du_batch on missing path vs valid siblings
        missing_path = sb / "does-not-exist" / "target"
        runner = helpers.CountingRunner(timeout=5.0, env=self.env)
        ctx = self._make_fs_ctx(roots=(sb,), runner=runner)
        batch_res = _measure_du_batch(
            [projects[0] / "target", missing_path, projects[1] / "target"],
            ctx,
        )
        self.assertEqual(batch_res[str(projects[0] / "target")], (2048, None))
        self.assertEqual(batch_res[str(projects[1] / "target")], (2048, None))
        miss_size, miss_err = batch_res[str(missing_path)]
        self.assertIsNone(miss_size)
        self.assertTrue(miss_err)

        # Full batch exit failure and timeout both mark all batch items keep (unsure)
        runner_fail = helpers.CountingRunner(
            timeout=5.0, env={**self.env, "FAKE_DU_EXIT": "2"}
        )
        ctx_fail = self._make_fs_ctx(roots=(sb,), runner=runner_fail)
        items_fail = scan_all(ctx_fail, providers=[FsProvider()])
        self.assertEqual(len(items_fail), 5)
        for it in items_fail:
            self.assertEqual(it.verdict, Verdict.KEEP)
            self.assertTrue(it.reason.startswith("unsure: "), it.reason)

        runner_slow = helpers.CountingRunner(
            timeout=0.1, env={**self.env, "FAKE_DU_SLEEP": "1.5"}
        )
        ctx_slow = self._make_fs_ctx(roots=(sb,), runner=runner_slow)
        items_slow = scan_all(ctx_slow, providers=[FsProvider()])
        self.assertEqual(len(items_slow), 5)
        for it in items_slow:
            self.assertEqual(it.verdict, Verdict.KEEP)
            self.assertTrue(it.reason.startswith("unsure: "), it.reason)

    def test_k6_provider_timings_footer_json_and_docs(self) -> None:
        sb = self.work_dir / "timings-sb"
        self._make_rust_project(sb, "crate-a")

        rc_json, out_json, err_json = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--json",
            ]
        )
        self.assertEqual(rc_json, 0, err_json)
        payload = json.loads(out_json)

        expected_top_keys = {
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
        }
        self.assertTrue(expected_top_keys.issubset(payload.keys()))
        self.assertIn("not_scanned", payload["summary"])
        self.assertEqual(payload["summary"]["not_scanned"], 0)
        for key in (
            "total_items",
            "total_bytes",
            "candidate_items",
            "candidate_bytes",
            "keep_items",
            "keep_bytes",
            "unsure_items",
        ):
            self.assertIn(key, payload["summary"])

        timings = payload["timings_seconds"]
        for prov in ("docker", "fs", "git", "models", "processes"):
            self.assertIn(prov, timings)
            self.assertIsInstance(timings[prov], (int, float))
            self.assertGreaterEqual(timings[prov], 0.0)

        rc_txt, out_txt, err_txt = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
            ]
        )
        self.assertEqual(rc_txt, 0, err_txt)
        idx_items = out_txt.index("Items (")
        idx_timings = out_txt.index("Provider timings:")
        self.assertLess(idx_items, idx_timings)
        footer_lines = out_txt[idx_timings:].strip().splitlines()
        self.assertEqual(footer_lines[0], "Provider timings:")
        footer_body = "\n".join(footer_lines[1:])
        for prov in ("docker", "fs", "git", "models", "processes"):
            self.assertRegex(footer_body, rf"(?m)^\s*{prov}\s+\d+\.\d{{3}}s$")

        report_doc = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("timings_seconds", report_doc)
        self.assertIn("not_scanned", report_doc)
        self.assertIn("--fail-on-partial", report_doc)
        self.assertIn("`5`", report_doc)

        readme_doc = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for flag in ("--jobs", "--budget-seconds", "--fail-on-partial"):
            self.assertIn(flag, readme_doc)

    def test_k7_readonly_and_allowlist_under_parallel_scan(self) -> None:
        sb = self.work_dir / "ro-parallel"
        sb.mkdir()
        for i in range(10):
            self._make_node_project(sb, f"proj-{i:02d}")
        before = helpers.snapshot_tree(sb)

        rc, out, err = self._invoke_cli(
            [
                "scan",
                "--root",
                str(sb),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--jobs",
                "3",
                "--json",
            ]
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["summary"]["total_items"], 10)
        self.assertEqual(before, helpers.snapshot_tree(sb))
        self.assertEqual(list(self.state_dir.rglob("*")), [])

        runner = helpers.CountingRunner(timeout=10.0, env=self.env)
        ctx = self._make_fs_ctx(roots=(sb,), runner=runner, jobs=3)
        scan_all(ctx, providers=[FsProvider(batch_size=3)])
        self.assertTrue(runner.calls)
        for argv in runner.calls:
            self.assertTrue(is_allowed_argv(argv), f"disallowed argv: {argv}")


if __name__ == "__main__":
    unittest.main()
