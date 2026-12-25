"""Tests for owner-only modes of saved scans, the free-space log and the alarm state."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith import cli
from sweepsmith.history import _append_free_space_log, _write_alarm_state

_TS = datetime(2026, 11, 19, 5, 0, tzinfo=UTC)


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


class TestStateFileModes(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        helpers._write_executable(self.bin_dir / "docker", "#!/bin/sh\nexit 1\n")
        self.addCleanup(os.umask, os.umask(0o022))

    def _write_both(self, state_dir: Path) -> tuple[Path, Path, list[str]]:
        log_path = state_dir / "free_space.jsonl"
        alarm_path = state_dir / "alarm-state.json"
        warnings: list[str] = []
        _append_free_space_log(log_path, ts=_TS, free_bytes=1024, warnings=warnings)
        _write_alarm_state(alarm_path, {"last_alarm_date": "2026-11-19"}, warnings=warnings)
        return log_path, alarm_path, warnings

    def test_saved_scan_and_its_new_folders_are_owner_only(self) -> None:
        root = self.work_dir / "save-root"
        root.mkdir()
        state_dir = self.tmp / "fresh" / "state"
        out = io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            contextlib.redirect_stdout(out),
        ):
            rc = cli.main(
                [
                    "scan",
                    "--root",
                    str(root),
                    "--home",
                    str(self.home),
                    "--state-dir",
                    str(state_dir),
                    "--save",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        saved = list((state_dir / "scans").glob("*.json"))
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0].read_text(encoding="utf-8"), out.getvalue())
        self.assertEqual(_mode(saved[0]), 0o600)
        self.assertEqual(_mode(state_dir / "scans"), 0o700)
        self.assertEqual(_mode(state_dir), 0o700)

    def test_link_in_place_of_a_state_file_keeps_the_permissions_of_its_target(self) -> None:
        shared = self.work_dir / "shared.jsonl"
        shared.write_text("", encoding="utf-8")
        shared.chmod(0o644)
        state_dir = self.tmp / "linked" / "state"
        state_dir.mkdir(parents=True)
        (state_dir / "free_space.jsonl").symlink_to(shared)
        self._write_both(state_dir)
        self.assertEqual(_mode(shared), 0o644)
        self.assertNotEqual(shared.read_text(encoding="utf-8"), "")

    def test_free_space_log_and_alarm_state_are_owner_only(self) -> None:
        state_dir = self.tmp / "fresh" / "state"
        log_path, alarm_path, warnings = self._write_both(state_dir)
        self.assertEqual(warnings, [])
        self.assertEqual(_mode(state_dir), 0o700)
        self.assertEqual(_mode(log_path), 0o600)
        self.assertEqual(_mode(alarm_path), 0o600)

    def test_existing_files_are_tightened_and_keep_their_content(self) -> None:
        for name in ("free_space.jsonl", "alarm-state.json"):
            path = self.state_dir / name
            path.write_text("{}\n", encoding="utf-8")
            path.chmod(0o644)

        log_path, alarm_path, warnings = self._write_both(self.state_dir)
        self.assertEqual(warnings, [])
        self.assertEqual(_mode(log_path), 0o600)
        self.assertEqual(_mode(alarm_path), 0o600)
        lines = log_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "{}")
        self.assertEqual(json.loads(lines[1])["free_bytes"], 1024)
        self.assertEqual(
            json.loads(alarm_path.read_text(encoding="utf-8")),
            {"last_alarm_date": "2026-11-19"},
        )

    def test_writing_works_where_chmod_does_not(self) -> None:
        log_path = self.state_dir / "free_space.jsonl"
        log_path.write_text("", encoding="utf-8")
        log_path.chmod(0o644)
        with mock.patch(
            "sweepsmith.statefiles.os.fchmod", side_effect=OSError("not supported")
        ) as fchmod:
            _, alarm_path, warnings = self._write_both(self.state_dir)
        fchmod.assert_called_once()
        self.assertEqual(warnings, [])
        self.assertEqual(len(log_path.read_text(encoding="utf-8").splitlines()), 1)
        self.assertTrue(alarm_path.is_file())


if __name__ == "__main__":
    unittest.main()
