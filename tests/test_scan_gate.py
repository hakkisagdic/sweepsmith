"""Tests for `sweepsmith scan --fail-over-gb` CI threshold gate."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith import cli

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
MiB = 1024 * 1024


class TestScanFailOverGbGate(helpers.SandboxTestCase):
    def _make_candidate_node_project(
        self, scan_root: Path, name: str = "stale-app", *, size_bytes: int = 60 * MiB
    ) -> Path:
        proj = scan_root / name
        self.write_sized_file(proj / "package.json", 64, age_days=20)
        self.write_sized_file(
            proj / "node_modules" / "pkg" / "bundle.bin",
            size_bytes,
            age_days=20,
        )
        self.set_tree_age(proj, 20)
        return proj

    def _run_scan_cli(self, scan_root: Path, *extra_args: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        argv = [
            "scan",
            "--root",
            str(scan_root),
            "--home",
            str(self.home),
            "--state-dir",
            str(self.state_dir),
            *extra_args,
        ]
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_check1_over_threshold_exits_3_and_writes_pathless_stderr_line(self) -> None:
        scan_root = self.work_dir / "check1"
        self._make_candidate_node_project(scan_root, size_bytes=60 * MiB)

        rc, out, err = self._run_scan_cli(scan_root, "--fail-over-gb", "0.01")
        self.assertEqual(rc, 3)
        self.assertIn("Summary:", out)
        self.assertIn("1 candidate (60.00 MiB)", out)
        self.assertEqual(
            err,
            "candidate bytes 60.00 MiB exceed limit 10.24 MiB\n",
        )
        self.assertNotIn(str(self.tmp), err)
        self.assertNotIn(str(scan_root), err)

        # Verify module CLI entrypoint propagates exit code 3 (`echo $?`).
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "scan",
                "--root",
                str(scan_root),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--fail-over-gb",
                "0.01",
            ],
            capture_output=True,
            text=True,
            env={**self.env, "PYTHONPATH": str(SRC_ROOT)},
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(
            proc.stderr,
            "candidate bytes 60.00 MiB exceed limit 10.24 MiB\n",
        )

    def test_check2_under_threshold_exits_0_with_empty_stderr(self) -> None:
        scan_root = self.work_dir / "check2"
        self._make_candidate_node_project(scan_root, size_bytes=60 * MiB)

        rc, out, err = self._run_scan_cli(scan_root, "--fail-over-gb", "5")
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("1 candidate (60.00 MiB)", out)

    def test_check3_without_flag_exits_0_and_stdout_and_save_are_unchanged(self) -> None:
        scan_root = self.work_dir / "check3"
        self._make_candidate_node_project(scan_root, size_bytes=60 * MiB)

        fixed_dt = datetime(2026, 11, 21, 19, 0, 0, tzinfo=UTC)
        with (
            mock.patch("sweepsmith.report.datetime") as mock_dt,
            mock.patch("sweepsmith.engine._monotonic", return_value=100.0),
        ):
            mock_dt.now.return_value = fixed_dt

            rc_plain, out_plain, err_plain = self._run_scan_cli(scan_root)
            rc_under, out_under, err_under = self._run_scan_cli(
                scan_root, "--fail-over-gb", "5"
            )
            rc_over, out_over, err_over = self._run_scan_cli(
                scan_root, "--fail-over-gb", "0.01"
            )

            rc_json_plain, json_plain, err_json_plain = self._run_scan_cli(
                scan_root, "--json"
            )
            rc_json_over, json_over, err_json_over = self._run_scan_cli(
                scan_root, "--json", "--save", "--fail-over-gb", "0.01"
            )

        self.assertEqual(rc_plain, 0)
        self.assertEqual(err_plain, "")
        self.assertEqual(rc_under, 0)
        self.assertEqual(err_under, "")
        self.assertEqual(rc_over, 3)
        self.assertEqual(
            err_over, "candidate bytes 60.00 MiB exceed limit 10.24 MiB\n"
        )
        self.assertEqual(out_plain, out_under)
        self.assertEqual(out_plain, out_over)

        self.assertEqual(rc_json_plain, 0)
        self.assertEqual(err_json_plain, "")
        self.assertEqual(rc_json_over, 3)
        self.assertEqual(
            err_json_over, "candidate bytes 60.00 MiB exceed limit 10.24 MiB\n"
        )
        self.assertEqual(json_plain, json_over)

        payload = json.loads(json_plain)
        self.assertEqual(payload["summary"]["candidate_bytes"], 60 * MiB)

        snapshots = list((self.state_dir / "scans").glob("*.json"))
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0].read_text(encoding="utf-8"), json_plain)

    def test_exact_boundary_is_strictly_greater(self) -> None:
        scan_root = self.work_dir / "boundary"
        proj = scan_root / "rust-crate"
        self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
        # 1 MiB == (1 / 1024) GiB == 0.0009765625 * 1024**3 exactly.
        self.write_sized_file(proj / "target" / "lib.rlib", MiB, age_days=10)
        self.set_tree_age(proj, 10)

        rc_eq, _, err_eq = self._run_scan_cli(
            scan_root, "--fail-over-gb", "0.0009765625"
        )
        self.assertEqual(rc_eq, 0)
        self.assertEqual(err_eq, "")

        self.write_sized_file(proj / "target" / "extra.rlib", 1024, age_days=10)
        self.set_tree_age(proj, 10)
        rc_gt, _, err_gt = self._run_scan_cli(
            scan_root, "--fail-over-gb", "0.0009765625"
        )
        self.assertEqual(rc_gt, 3)
        self.assertIn("exceed limit 1.00 MiB", err_gt)

    def test_invalid_fail_over_gb_values_raise_system_exit_2(self) -> None:
        scan_root = self.work_dir / "invalid"
        scan_root.mkdir()
        bad_values = ("0", "0.0", "-0.0", "-1", "nan", "NaN", "inf", "-inf", "abc")

        for bad in bad_values:
            with self.subTest(value=bad):
                out = io.StringIO()
                err = io.StringIO()
                with (
                    mock.patch.dict(os.environ, self.env, clear=True),
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(err),
                    self.assertRaises(SystemExit) as ctx,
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
                            "--fail-over-gb",
                            bad,
                        ]
                    )
                self.assertEqual(ctx.exception.code, 2)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("argument --fail-over-gb:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
