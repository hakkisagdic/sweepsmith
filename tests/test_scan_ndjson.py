"""Tests for `sweepsmith scan --ndjson`."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
MiB = 1024 * 1024


class TestScanNdjson(helpers.SandboxTestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(self.env, PYTHONPATH=str(SRC_ROOT))
        return subprocess.run(
            [sys.executable, "-m", "sweepsmith", *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )

    def _scan(self, root: Path, *flags: str) -> subprocess.CompletedProcess[str]:
        return self._run_cli(
            "scan",
            "--root",
            str(root),
            "--home",
            str(self.home),
            "--state-dir",
            str(self.state_dir),
            *flags,
        )

    def _stale_node_sandbox(self) -> Path:
        root = self.work_dir / "scan-root"
        project = root / "node-app"
        self.write_sized_file(project / "package.json", 32, age_days=20)
        self.write_sized_file(
            project / "node_modules" / "pkg" / "bundle.bin", 51 * MiB, age_days=20
        )
        self.set_tree_age(project, 20)
        return root

    def _ndjson_lines(self, root: Path) -> list[dict]:
        proc = self._scan(root, "--ndjson")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.endswith("\n"))
        return [json.loads(line) for line in proc.stdout.splitlines()]

    def _json_report(self, root: Path) -> dict:
        proc = self._scan(root, "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_lines_are_meta_items_summary(self) -> None:
        records = self._ndjson_lines(self._stale_node_sandbox())
        self.assertGreaterEqual(len(records), 3)
        self.assertEqual(records[0]["type"], "meta")
        self.assertEqual(records[0]["schema_version"], 1)
        self.assertEqual(records[-1]["type"], "summary")
        self.assertTrue(all(r["type"] == "item" for r in records[1:-1]))

    def test_item_line_count_matches_json_total_items(self) -> None:
        root = self._stale_node_sandbox()
        records = self._ndjson_lines(root)
        json_report = self._json_report(root)
        items = [r for r in records if r["type"] == "item"]
        self.assertEqual(len(items), json_report["summary"]["total_items"])
        self.assertGreaterEqual(len(items), 1)

    def test_item_paths_match_json(self) -> None:
        root = self._stale_node_sandbox()
        records = self._ndjson_lines(root)
        json_report = self._json_report(root)
        self.assertEqual(
            [r["path"] for r in records if r["type"] == "item"],
            [i["path"] for i in json_report["items"]],
        )

    def test_summary_candidate_bytes_matches_json(self) -> None:
        root = self._stale_node_sandbox()
        records = self._ndjson_lines(root)
        json_report = self._json_report(root)
        summary = records[-1]
        self.assertEqual(summary["summary"], json_report["summary"])
        self.assertEqual(
            summary["summary"]["candidate_bytes"],
            json_report["summary"]["candidate_bytes"],
        )
        self.assertGreater(summary["summary"]["candidate_bytes"], 0)
        self.assertEqual(
            summary["totals_by_category"], json_report["totals_by_category"]
        )
        self.assertEqual(summary["totals_by_class"], json_report["totals_by_class"])

    def test_json_and_ndjson_are_mutually_exclusive(self) -> None:
        proc = self._scan(self._stale_node_sandbox(), "--json", "--ndjson")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--json", proc.stderr)
        self.assertIn("--ndjson", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_json_output_unchanged_by_ndjson_support(self) -> None:
        root = self._stale_node_sandbox()
        report = self._json_report(root)
        report.pop("generated_at")
        report.pop("timings_seconds")
        ndjson = self._ndjson_lines(root)
        # --json keeps the single-object schema: top-level keys and item dicts as before.
        self.assertEqual(
            list(report),
            [
                "schema_version",
                "roots",
                "warnings",
                "summary",
                "totals_by_category",
                "totals_by_class",
                "totals_by_owner",
                "report_only",
                "items",
            ],
        )
        self.assertEqual(report["schema_version"], 1)
        items = [dict(r) for r in ndjson if r["type"] == "item"]
        for item in items:
            item.pop("type")
        self.assertEqual(items, report["items"])

    def test_empty_root_emits_meta_and_summary_only(self) -> None:
        root = self.work_dir / "empty-root"
        root.mkdir()
        proc = self._scan(root, "--ndjson")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["type"], "meta")
        self.assertEqual(json.loads(lines[1])["type"], "summary")
        self.assertEqual(json.loads(lines[1])["summary"]["total_items"], 0)

    def test_sandbox_path_isolates_system_bin_directories(self) -> None:
        parts = self.env["PATH"].split(os.pathsep)
        self.assertNotIn("/usr/bin", parts)
        self.assertNotIn("/bin", parts)
        self.assertIsNone(shutil.which("docker", path=self.env["PATH"]))
        self.assertIsNone(shutil.which("ollama", path=self.env["PATH"]))
        if shutil.which("git", path="/usr/bin:/bin") or shutil.which("git"):
            git_path = shutil.which("git", path=self.env["PATH"])
            self.assertIsNotNone(git_path)
            assert git_path is not None
            self.assertFalse(Path(git_path).is_relative_to(self.bin_dir))


if __name__ == "__main__":
    unittest.main()
