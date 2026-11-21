"""Tests for daily category history, growth reports, 24h alarm, and static safety (H1-H6)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.run import DisallowedCommandError, run_notify
from sweepsmith.trashinfo import BYTES_PER_GB

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
MiB = 1024 * 1024
GiB = BYTES_PER_GB


def _write_snapshot(
    scans_dir: Path,
    *,
    stamp: str,
    generated_at: str,
    category_bytes: dict[str, int],
    free_bytes: int | None = None,
    items: list[dict[str, object]] | None = None,
) -> Path:
    scans_dir.mkdir(parents=True, exist_ok=True)
    totals_by_category = {
        cat: {
            "count": 1 if byte_count > 0 else 0,
            "bytes": byte_count,
            "candidate_count": 0,
            "candidate_bytes": 0,
            "keep_count": 1 if byte_count > 0 else 0,
            "keep_bytes": byte_count,
        }
        for cat, byte_count in category_bytes.items()
    }
    total_bytes = sum(category_bytes.values())
    payload: dict[str, object] = {
        "schema_version": 1,
        "generated_at": generated_at,
        "roots": ["/tmp/fake-root"],
        "warnings": [],
        "summary": {
            "total_items": len(items) if items is not None else len(category_bytes),
            "total_bytes": total_bytes,
            "candidate_items": 0,
            "candidate_bytes": 0,
            "keep_items": len(category_bytes),
            "keep_bytes": total_bytes,
            "unsure_items": 0,
        },
        "totals_by_category": totals_by_category,
        "totals_by_class": {},
        "items": items if items is not None else [],
    }
    if free_bytes is not None:
        payload["free_bytes"] = free_bytes

    target = scans_dir / f"scan-{stamp}.json"
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def _write_sparse_file(path: Path, size_bytes: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        fh.truncate(size_bytes)
    return path


class TestHistoryAndAlarm(helpers.SandboxTestCase):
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

    def test_h1_seven_daily_snapshots_table_and_growth_text_and_json(self) -> None:
        scans_dir = self.state_dir / "scans"
        fake_trash = self.work_dir / "FakeTrash"
        _write_sparse_file(fake_trash / "old.bin", 12 * GiB)

        base = {
            "docker": 10 * GiB,
            "models": 20 * GiB,
            "caches": 5 * GiB,
            "deps/build": 8 * GiB,
            "worktrees": 2 * GiB,
            "temp": 1 * GiB,
            "logs": 1 * GiB,
            "trash": 6 * GiB,
            "other": 1 * GiB,
        }
        daily_steps = {
            "docker": 2 * GiB,
            "models": 3 * GiB,
            "caches": 1 * GiB,
            "deps/build": 1 * GiB,
            "worktrees": 0,
            "temp": 1 * GiB,
            "logs": 0,
            "trash": 1 * GiB,
            "other": 0,
        }

        for day_idx in range(7):
            day_num = 13 + day_idx
            cats = {
                cat: base[cat] + (day_idx * daily_steps[cat]) for cat in base
            }
            _write_snapshot(
                scans_dir,
                stamp=f"202611{day_num:02d}T030000Z",
                generated_at=f"2026-11-{day_num:02d}T03:00:00Z",
                category_bytes=cats,
                free_bytes=(200 - (day_idx * 8)) * GiB,
            )

        proc_json = self._run_cli(
            "history",
            "--days",
            "7",
            "--state-dir",
            str(self.state_dir),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        data = json.loads(proc_json.stdout)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["days"], 7)

        rows = data["rows"]
        self.assertEqual(len(rows), 7)
        self.assertEqual(
            [r["date"] for r in rows],
            [f"2026-11-{13 + i:02d}" for i in range(7)],
        )
        self.assertTrue(all(r["measured"] for r in rows))

        expected_growth = {cat: 6 * daily_steps[cat] for cat in base}
        self.assertEqual(data["category_growth"], expected_growth)
        self.assertEqual(data["trash"]["size_bytes"], 12 * GiB)
        self.assertEqual(data["trash"]["status"], "Trash holds 12 GB")

        proc_text = self._run_cli(
            "history",
            "--days",
            "7",
            "--state-dir",
            str(self.state_dir),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
        )
        self.assertEqual(proc_text.returncode, 0, proc_text.stderr)
        out = proc_text.stdout
        for i in range(7):
            self.assertIn(f"2026-11-{13 + i:02d}", out)
        for cat in base:
            self.assertIn(cat, out)
        self.assertIn("Category growth:", out)
        self.assertIn("Trash holds 12 GB", out)

    def test_h3_missing_days_show_not_measured_never_zero(self) -> None:
        scans_dir = self.state_dir / "scans"
        fake_trash = self.work_dir / "FakeTrash"
        _write_sparse_file(fake_trash / "a.bin", 2 * GiB)

        present_days = (13, 14, 16, 17, 19)
        for day_num in present_days:
            _write_snapshot(
                scans_dir,
                stamp=f"202611{day_num:02d}T030000Z",
                generated_at=f"2026-11-{day_num:02d}T03:00:00Z",
                category_bytes={
                    "docker": 4 * GiB,
                    "models": 8 * GiB,
                    "caches": 2 * GiB,
                    "deps/build": 3 * GiB,
                    "worktrees": 1 * GiB,
                    "temp": 1 * GiB,
                    "logs": 1 * GiB,
                    "trash": 2 * GiB,
                    "other": 1 * GiB,
                },
                free_bytes=180 * GiB,
            )

        proc_text = self._run_cli(
            "history",
            "--days",
            "7",
            "--end-date",
            "2026-11-19",
            "--state-dir",
            str(self.state_dir),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
        )
        self.assertEqual(proc_text.returncode, 0, proc_text.stderr)
        lines = proc_text.stdout.splitlines()
        for missing_date in ("2026-11-15", "2026-11-18"):
            matching = [ln for ln in lines if ln.strip().startswith(missing_date)]
            self.assertEqual(len(matching), 1, f"expected one row for {missing_date}")
            remainder = matching[0].split(missing_date, 1)[1].strip()
            self.assertEqual(remainder, "not measured")
            self.assertNotIn("0", remainder)

        proc_json = self._run_cli(
            "history",
            "--days",
            "7",
            "--end-date",
            "2026-11-19",
            "--state-dir",
            str(self.state_dir),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        by_date = {row["date"]: row for row in payload["rows"]}
        for missing_date in ("2026-11-15", "2026-11-18"):
            row = by_date[missing_date]
            self.assertFalse(row["measured"])
            self.assertEqual(row["status"], "not measured")
            self.assertIsNone(row["total_bytes"])
            self.assertIsNone(row["free_bytes"])
            self.assertTrue(all(v is None for v in row["categories"].values()))

        # Empty scans dir should also produce 7 "not measured" rows cleanly.
        empty_state = self.work_dir / "empty-state"
        proc_empty = self._run_cli(
            "history",
            "--days",
            "7",
            "--end-date",
            "2026-11-19",
            "--state-dir",
            str(empty_state),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(proc_empty.returncode, 0, proc_empty.stderr)
        empty_data = json.loads(proc_empty.stdout)
        self.assertEqual(len(empty_data["rows"]), 7)
        self.assertTrue(all(not r["measured"] for r in empty_data["rows"]))

    def test_h2_and_h4_alarm_notify_once_with_top_three_and_deduplicates_same_day(self) -> None:
        notify_log = self.work_dir / "notify-calls.jsonl"
        notify_script = self.bin_dir / "fake-notify"
        notify_script.write_text(
            f"""#!{sys.executable}
import json
import os
import sys

record = {{
    "argv": sys.argv[1:],
    "stdin": sys.stdin.read(),
    "top_env": os.environ.get("SWEEPSMITH_ALARM_TOP_CATEGORIES", ""),
    "date_env": os.environ.get("SWEEPSMITH_ALARM_DATE", ""),
    "lost_gb_env": os.environ.get("SWEEPSMITH_ALARM_LOST_GB", ""),
}}
with open({str(notify_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")
""",
            encoding="utf-8",
        )
        notify_script.chmod(0o755)

        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text(
            f'alarm_gb = 60\nnotify_cmd = ["{notify_script}", "--tag", "disk"]\n',
            encoding="utf-8",
        )

        scans_dir = self.state_dir / "scans"
        # Day 1 baseline: 200 GiB free
        _write_snapshot(
            scans_dir,
            stamp="20261118T030000Z",
            generated_at="2026-11-18T03:00:00Z",
            category_bytes={
                "docker": 10 * GiB,
                "models": 10 * GiB,
                "caches": 5 * GiB,
                "deps/build": 5 * GiB,
                "worktrees": 1 * GiB,
                "temp": 1 * GiB,
                "logs": 1 * GiB,
                "other": 1 * GiB,
            },
            free_bytes=200 * GiB,
            items=[
                {"category": "docker", "size_bytes": 10 * GiB, "owner": "sess-a"},
                {"category": "models", "size_bytes": 10 * GiB, "owner": "sess-b"},
            ],
        )

        # First check: only 20 GiB drop (200 -> 180) must NOT notify
        _write_snapshot(
            scans_dir,
            stamp="20261119T020000Z",
            generated_at="2026-11-19T02:00:00Z",
            category_bytes={
                "docker": 20 * GiB,
                "models": 15 * GiB,
                "caches": 8 * GiB,
                "deps/build": 5 * GiB,
                "worktrees": 1 * GiB,
                "temp": 2 * GiB,
                "logs": 2 * GiB,
                "other": 1 * GiB,
            },
            free_bytes=180 * GiB,
        )
        no_alarm_proc = self._run_cli(
            "alarm",
            "--state-dir",
            str(self.state_dir),
            "--machine",
            str(machine_file),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(no_alarm_proc.returncode, 0, no_alarm_proc.stderr)
        no_alarm_data = json.loads(no_alarm_proc.stdout)
        self.assertFalse(no_alarm_data["triggered"])
        self.assertFalse(no_alarm_data["notified"])
        self.assertFalse(notify_log.exists())

        # Now same day 15:00Z: free space plunges to 115 GiB (85 GiB lost vs 200 GiB baseline).
        # 5 categories grew vs 2026-11-18: docker +40, models +25, caches +12, temp +5, logs +1.
        _write_snapshot(
            scans_dir,
            stamp="20261119T150000Z",
            generated_at="2026-11-19T15:00:00Z",
            category_bytes={
                "docker": 50 * GiB,
                "models": 35 * GiB,
                "caches": 17 * GiB,
                "deps/build": 5 * GiB,
                "worktrees": 1 * GiB,
                "temp": 6 * GiB,
                "logs": 2 * GiB,
                "other": 1 * GiB,
            },
            free_bytes=115 * GiB,
            items=[
                {"category": "docker", "size_bytes": 45 * GiB, "owner": "sess-a"},
                {"category": "docker", "size_bytes": 5 * GiB, "owner": "sess-z"},
                {"category": "models", "size_bytes": 35 * GiB, "owner": "sess-b"},
                {"category": "caches", "size_bytes": 17 * GiB, "owner": None},
            ],
        )

        alarm_proc_1 = self._run_cli(
            "alarm",
            "--state-dir",
            str(self.state_dir),
            "--machine",
            str(machine_file),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(alarm_proc_1.returncode, 0, alarm_proc_1.stderr)
        alarm_data_1 = json.loads(alarm_proc_1.stdout)
        self.assertTrue(alarm_data_1["triggered"])
        self.assertTrue(alarm_data_1["notified"])
        self.assertFalse(alarm_data_1["suppressed"])
        top_cats = [entry["category"] for entry in alarm_data_1["top_categories"]]
        self.assertEqual(top_cats, ["docker", "models", "caches"])
        self.assertEqual(alarm_data_1["top_categories"][0]["likely_owner"], "sess-a")
        self.assertEqual(alarm_data_1["top_categories"][1]["likely_owner"], "sess-b")

        lines = notify_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        call_1 = json.loads(lines[0])
        self.assertEqual(call_1["argv"][:2], ["--tag", "disk"])
        self.assertEqual(call_1["top_env"], "docker,models,caches")
        self.assertEqual(call_1["date_env"], "2026-11-19")
        msg_1 = call_1["argv"][2]
        self.assertEqual(msg_1 + "\n", call_1["stdin"])
        for cat in ("docker", "models", "caches"):
            self.assertIn(cat, msg_1)
        self.assertNotIn("temp", msg_1)
        self.assertNotIn("logs", msg_1)

        # H4: Second alarm check on the same day must NOT repeat notification.
        alarm_proc_2 = self._run_cli(
            "alarm",
            "--state-dir",
            str(self.state_dir),
            "--machine",
            str(machine_file),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(alarm_proc_2.returncode, 0, alarm_proc_2.stderr)
        alarm_data_2 = json.loads(alarm_proc_2.stdout)
        self.assertTrue(alarm_data_2["triggered"])
        self.assertFalse(alarm_data_2["notified"])
        self.assertTrue(alarm_data_2["suppressed"])
        self.assertEqual(len(notify_log.read_text(encoding="utf-8").splitlines()), 1)

        # Next day (2026-11-20): another 70 GiB drop (115 -> 45) fires once again.
        _write_snapshot(
            scans_dir,
            stamp="20261120T150000Z",
            generated_at="2026-11-20T15:00:00Z",
            category_bytes={
                "docker": 60 * GiB,
                "models": 85 * GiB,
                "caches": 25 * GiB,
                "deps/build": 5 * GiB,
                "worktrees": 1 * GiB,
                "temp": 6 * GiB,
                "logs": 2 * GiB,
                "other": 1 * GiB,
            },
            free_bytes=45 * GiB,
            items=[
                {"category": "models", "size_bytes": 85 * GiB, "owner": "sess-b"},
            ],
        )
        alarm_proc_3 = self._run_cli(
            "alarm",
            "--state-dir",
            str(self.state_dir),
            "--machine",
            str(machine_file),
            "--home",
            str(self.home),
        )
        self.assertEqual(alarm_proc_3.returncode, 0, alarm_proc_3.stderr)
        self.assertIn("models", alarm_proc_3.stdout)
        self.assertEqual(len(notify_log.read_text(encoding="utf-8").splitlines()), 2)

    def test_h5_history_cli_with_25gb_5gb_and_unreadable_trash(self) -> None:
        trash_25 = self.work_dir / "Trash25"
        _write_sparse_file(trash_25 / "big.bin", 25 * GiB)
        proc_25 = self._run_cli(
            "history",
            "--state-dir",
            str(self.state_dir),
            "--trash-dir",
            str(trash_25),
            "--home",
            str(self.home),
        )
        self.assertEqual(proc_25.returncode, 0, proc_25.stderr)
        self.assertIn(
            "Trash holds 25 GB: emptying is recommended (only the owner empties it)",
            proc_25.stdout,
        )

        trash_5 = self.work_dir / "Trash5"
        _write_sparse_file(trash_5 / "small.bin", 5 * GiB)
        proc_5 = self._run_cli(
            "history",
            "--state-dir",
            str(self.state_dir),
            "--trash-dir",
            str(trash_5),
            "--home",
            str(self.home),
        )
        self.assertEqual(proc_5.returncode, 0, proc_5.stderr)
        self.assertIn("Trash holds 5 GB", proc_5.stdout)
        self.assertNotIn("emptying is recommended", proc_5.stdout)

        if os.geteuid() != 0:
            trash_bad = self.work_dir / "TrashUnreadable"
            trash_bad.mkdir()
            os.chmod(trash_bad, 0o000)
            self.addCleanup(os.chmod, trash_bad, 0o700)
            proc_bad = self._run_cli(
                "history",
                "--state-dir",
                str(self.state_dir),
                "--trash-dir",
                str(trash_bad),
                "--home",
                str(self.home),
                "--json",
            )
            self.assertEqual(proc_bad.returncode, 0, proc_bad.stderr)
            bad_payload = json.loads(proc_bad.stdout)
            self.assertFalse(bad_payload["trash"]["known"])
            self.assertIsNone(bad_payload["trash"]["size_bytes"])
            self.assertEqual(bad_payload["trash"]["status"], "Trash size unknown")

    def test_slice1_snapshots_without_trash_bucket_keep_trash_unmeasured(self) -> None:
        scans_dir = self.state_dir / "scans"
        fake_trash = self.work_dir / "FakeTrash"
        _write_sparse_file(fake_trash / "item.bin", 6 * GiB)
        # Slice 1 scan snapshots have 8 buckets and no "trash" bucket.
        for day_num in (18, 19):
            _write_snapshot(
                scans_dir,
                stamp=f"202611{day_num:02d}T030000Z",
                generated_at=f"2026-11-{day_num:02d}T03:00:00Z",
                category_bytes={
                    "deps/build": day_num * GiB,
                    "caches": 1 * GiB,
                    "temp": 1 * GiB,
                    "logs": 1 * GiB,
                    "worktrees": 1 * GiB,
                    "docker": 1 * GiB,
                    "models": 1 * GiB,
                    "other": 1 * GiB,
                },
            )

        proc_json = self._run_cli(
            "history",
            "--days",
            "2",
            "--state-dir",
            str(self.state_dir),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        self.assertTrue(all(r["categories"]["trash"] is None for r in payload["rows"]))
        self.assertIsNone(payload["category_growth"]["trash"])
        self.assertEqual(payload["trash"]["size_bytes"], 6 * GiB)
        self.assertEqual(payload["trash"]["status"], "Trash holds 6 GB")

    def test_alarm_df_and_free_space_log_fallback_plus_failed_notify_retry(self) -> None:
        scans_dir = self.state_dir / "scans"
        _write_snapshot(
            scans_dir,
            stamp="20261118T030000Z",
            generated_at="2026-11-18T03:00:00Z",
            category_bytes={"docker": 10 * GiB, "models": 5 * GiB, "caches": 1 * GiB},
        )
        _write_snapshot(
            scans_dir,
            stamp="20261119T030000Z",
            generated_at="2026-11-19T03:00:00Z",
            category_bytes={"docker": 60 * GiB, "models": 25 * GiB, "caches": 4 * GiB},
        )

        # Day 1: seed free_space.jsonl at 200 GiB
        p1 = self._run_cli(
            "alarm",
            "--state-dir",
            str(self.state_dir),
            "--home",
            str(self.home),
            "--free-bytes",
            str(200 * GiB),
            "--now",
            "2026-11-18T03:00:00Z",
            "--json",
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertFalse(json.loads(p1.stdout)["triggered"])

        # Day 2 with failing notify command -> should NOT suppress retry
        fail_notify = self.bin_dir / "fail-notify"
        fail_notify.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fail_notify.chmod(0o755)
        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text(
            f'alarm_gb = 60\nnotify_cmd = ["{fail_notify}"]\n',
            encoding="utf-8",
        )
        # Uses fake df on PATH (50 GiB available) -> 200 GiB -> 50 GiB = 150 GiB drop
        p2 = self._run_cli(
            "alarm",
            "--state-dir",
            str(self.state_dir),
            "--machine",
            str(machine_file),
            "--home",
            str(self.home),
            "--now",
            "2026-11-19T03:00:00Z",
            "--json",
        )
        self.assertEqual(p2.returncode, 0, p2.stderr)
        d2 = json.loads(p2.stdout)
        self.assertTrue(d2["triggered"])
        self.assertFalse(d2["notified"])
        self.assertFalse(d2["suppressed"])
        self.assertEqual(
            [c["category"] for c in d2["top_categories"]],
            ["docker", "models", "caches"],
        )
        self.assertFalse((self.state_dir / "alarm-state.json").exists())

        # Fix notify command and retry same day -> now notifies once
        ok_notify = self.bin_dir / "ok-notify"
        ok_notify.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ok_notify.chmod(0o755)
        machine_file.write_text(
            f'alarm_gb = 60\nnotify_cmd = ["{ok_notify}"]\n',
            encoding="utf-8",
        )
        p3 = self._run_cli(
            "alarm",
            "--state-dir",
            str(self.state_dir),
            "--machine",
            str(machine_file),
            "--home",
            str(self.home),
            "--now",
            "2026-11-19T03:05:00Z",
            "--json",
        )
        self.assertEqual(p3.returncode, 0, p3.stderr)
        d3 = json.loads(p3.stdout)
        self.assertTrue(d3["triggered"])
        self.assertTrue(d3["notified"])
        self.assertFalse(d3["suppressed"])
        self.assertTrue((self.state_dir / "alarm-state.json").exists())

    def test_old_and_new_snapshots_with_totals_by_owner_load_without_warnings(self) -> None:
        from datetime import date, timedelta

        fake_trash = self.work_dir / "FakeTrash"
        _write_sparse_file(fake_trash / "item.bin", 1 * GiB)

        # Check 4: Old-format snapshot (saved before totals_by_owner existed) loads cleanly.
        old_state = self.work_dir / "old-state"
        old_snap = _write_snapshot(
            old_state / "scans",
            stamp="20261118T030000Z",
            generated_at="2026-11-18T03:00:00Z",
            category_bytes={
                "deps/build": 2 * MiB,
                "caches": 0,
                "temp": 10 * MiB,
                "logs": 0,
                "worktrees": 0,
                "docker": 0,
                "models": 0,
                "other": 0,
            },
        )
        old_raw = json.loads(old_snap.read_text(encoding="utf-8"))
        self.assertNotIn("totals_by_owner", old_raw)

        proc_old_json = self._run_cli(
            "history",
            "--days",
            "2",
            "--end-date",
            "2026-11-18",
            "--state-dir",
            str(old_state),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(proc_old_json.returncode, 0, proc_old_json.stderr)
        self.assertEqual(proc_old_json.stderr, "")
        old_hist = json.loads(proc_old_json.stdout)
        self.assertEqual(old_hist["warnings"], [])

        proc_old_text = self._run_cli(
            "history",
            "--days",
            "2",
            "--end-date",
            "2026-11-18",
            "--state-dir",
            str(old_state),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
        )
        self.assertEqual(proc_old_text.returncode, 0, proc_old_text.stderr)
        self.assertEqual(proc_old_text.stderr, "")
        self.assertNotIn("Warnings", proc_old_text.stdout)

        # Check 6: `scan --save` snapshot containing totals_by_owner loads in `history`
        # with no warnings and unchanged growth output.
        new_state = self.work_dir / "new-state"
        scans_dir = new_state / "scans"
        scan_root = self.work_dir / "save-owner-root"
        stale_tmp = scan_root / "acme-job"
        self.write_sized_file(stale_tmp / "out.bin", 60 * MiB, age_days=3)
        self.set_tree_age(stale_tmp, 3)

        rust_proj = scan_root / "crate"
        self.write_sized_file(rust_proj / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(rust_proj / "target" / "a.rlib", 6 * MiB, age_days=10)
        self.set_tree_age(rust_proj, 10)

        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text(
            '[temp_prefixes]\n"acme-*" = "agent-a"\n',
            encoding="utf-8",
        )

        proc_scan = self._run_cli(
            "scan",
            "--root",
            str(scan_root),
            "--machine",
            str(machine_file),
            "--state-dir",
            str(new_state),
            "--home",
            str(self.home),
            "--save",
            "--json",
        )
        self.assertEqual(proc_scan.returncode, 0, proc_scan.stderr)
        saved_files = sorted(scans_dir.glob("scan-*.json"))
        self.assertEqual(len(saved_files), 1)
        saved_payload = json.loads(saved_files[0].read_text(encoding="utf-8"))
        self.assertIn("totals_by_owner", saved_payload)
        self.assertEqual(
            list(saved_payload["totals_by_owner"].keys()),
            ["agent-a", "unattributed"],
        )

        saved_date = date.fromisoformat(saved_payload["generated_at"][:10])
        prev_day = saved_date - timedelta(days=1)
        _write_snapshot(
            scans_dir,
            stamp=prev_day.strftime("%Y%m%d") + "T030000Z",
            generated_at=f"{prev_day.isoformat()}T03:00:00Z",
            category_bytes={
                "deps/build": 2 * MiB,
                "caches": 0,
                "temp": 10 * MiB,
                "logs": 0,
                "worktrees": 0,
                "docker": 0,
                "models": 0,
                "other": 0,
            },
        )

        proc_new_json = self._run_cli(
            "history",
            "--days",
            "2",
            "--end-date",
            saved_date.isoformat(),
            "--state-dir",
            str(new_state),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(proc_new_json.returncode, 0, proc_new_json.stderr)
        self.assertEqual(proc_new_json.stderr, "")
        new_hist = json.loads(proc_new_json.stdout)
        self.assertEqual(new_hist["warnings"], [])
        self.assertEqual(new_hist["category_growth"]["temp"], 50 * MiB)
        self.assertEqual(new_hist["category_growth"]["deps/build"], 4 * MiB)
        self.assertEqual(new_hist["total_growth_bytes"], 54 * MiB)

        proc_new_text = self._run_cli(
            "history",
            "--days",
            "2",
            "--end-date",
            saved_date.isoformat(),
            "--state-dir",
            str(new_state),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
        )
        self.assertEqual(proc_new_text.returncode, 0, proc_new_text.stderr)
        self.assertNotIn("Warnings", proc_new_text.stdout)

        # Stripping totals_by_owner from the saved snapshot yields identical history output.
        stripped_payload = {
            k: v for k, v in saved_payload.items() if k != "totals_by_owner"
        }
        saved_files[0].write_text(
            json.dumps(stripped_payload, indent=2) + "\n", encoding="utf-8"
        )
        proc_without_json = self._run_cli(
            "history",
            "--days",
            "2",
            "--end-date",
            saved_date.isoformat(),
            "--state-dir",
            str(new_state),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
            "--json",
        )
        self.assertEqual(proc_without_json.stdout, proc_new_json.stdout)
        proc_without_text = self._run_cli(
            "history",
            "--days",
            "2",
            "--end-date",
            saved_date.isoformat(),
            "--state-dir",
            str(new_state),
            "--trash-dir",
            str(fake_trash),
            "--home",
            str(self.home),
        )
        self.assertEqual(proc_without_text.stdout, proc_new_text.stdout)

    def test_run_notify_rejects_dangerous_commands(self) -> None:
        for bad in (["rm", "-rf", "/"], ["pkill", "foo"], ["osascript", "-e", "x"], []):
            with self.assertRaises(DisallowedCommandError):
                run_notify(bad)

    def test_h6_static_no_delete_move_unlink_or_trash_emptying_in_slice_files(self) -> None:
        slice_files = (
            SRC_ROOT / "sweepsmith" / "history.py",
            SRC_ROOT / "sweepsmith" / "trashinfo.py",
            SRC_ROOT / "sweepsmith" / "commands" / "history.py",
            SRC_ROOT / "sweepsmith" / "commands" / "alarm.py",
        )
        forbidden_calls = {
            ("os", "remove"),
            ("os", "unlink"),
            ("os", "rmdir"),
            ("os", "removedirs"),
            ("os", "rename"),
            ("os", "renames"),
            ("os", "replace"),
            ("shutil", "rmtree"),
            ("shutil", "move"),
            ("shutil", "copy"),
        }
        forbidden_tokens = (
            "os.remove",
            "os.unlink",
            "os.rmdir",
            "os.removedirs",
            "os.rename",
            "os.renames",
            "os.replace",
            "shutil.rmtree",
            "shutil.move",
            "/usr/bin/trash",
            "trash.sh",
            "emptytrash",
            "empty_trash",
            "empty trash",
            "osascript",
            "send2trash",
            "rm -rf",
        )

        for path in slice_files:
            self.assertTrue(path.is_file(), f"missing slice file: {path}")
            text = path.read_text(encoding="utf-8")
            lowered = text.lower()
            for token in forbidden_tokens:
                self.assertNotIn(token, lowered, f"forbidden token {token!r} in {path}")

            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(
                            alias.name,
                            "subprocess",
                            f"forbidden subprocess import in {path}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotEqual(
                        node.module,
                        "subprocess",
                        f"forbidden subprocess import in {path}",
                    )
                elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    pair = (node.value.id, node.attr)
                    self.assertNotIn(
                        pair,
                        forbidden_calls,
                        f"forbidden call {pair} in {path}",
                    )
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr in {"unlink", "rmdir", "rename"}:
                        self.fail(f"forbidden Path method .{node.func.attr}() in {path}")
                    if (
                        node.func.attr == "replace"
                        and len(node.args) == 1
                        and not node.keywords
                    ):
                        self.fail(f"forbidden Path.replace() in {path}")


if __name__ == "__main__":
    unittest.main()
