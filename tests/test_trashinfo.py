"""Tests for Trash size measurement, machine threshold config, and fail-closed unknown status (H5)."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.config import MachineConfig, load_machine_config
from sweepsmith.trashinfo import BYTES_PER_GB, measure_trash, resolve_trash_dir


def _write_sparse_file(path: Path, size_bytes: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        fh.truncate(size_bytes)
    return path


class TestTrashInfo(helpers.SandboxTestCase):
    def test_machine_config_trash_advice_gb_default_custom_and_invalid(self) -> None:
        self.assertEqual(MachineConfig().trash_advice_gb, 20.0)

        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text("trash_advice_gb = 12.5\n", encoding="utf-8")
        warnings: list[str] = []
        cfg = load_machine_config(machine_file, home=self.home, warnings=warnings)
        self.assertEqual(warnings, [])
        self.assertEqual(cfg.trash_advice_gb, 12.5)

        for bad_val in ("true", "-5", '"big"'):
            machine_file.write_text(f"trash_advice_gb = {bad_val}\n", encoding="utf-8")
            bad_warnings: list[str] = []
            bad_cfg = load_machine_config(machine_file, home=self.home, warnings=bad_warnings)
            self.assertEqual(bad_cfg.trash_advice_gb, 20.0)
            self.assertEqual(len(bad_warnings), 1)
            self.assertIn("trash_advice_gb", bad_warnings[0])

    def test_resolve_trash_dir_precedence(self) -> None:
        explicit = self.work_dir / "ExplicitTrash"
        env_trash = self.work_dir / "EnvTrash"
        env = {"SWEEPSMITH_TRASH_DIR": str(env_trash), "SWEEPSMITH_HOME": str(self.home)}

        self.assertEqual(resolve_trash_dir(explicit, home=self.home, env=env), explicit)
        self.assertEqual(resolve_trash_dir(None, home=self.home, env=env), env_trash)
        self.assertEqual(
            resolve_trash_dir(None, home=self.home, env={}),
            self.home / ".Trash",
        )

    def test_h5_sparse_25gb_gives_advice_and_5gb_does_not(self) -> None:
        fake_trash = self.work_dir / "FakeTrash"
        fake_trash.mkdir()
        _write_sparse_file(fake_trash / "bundle.bin", 25 * BYTES_PER_GB)
        before = helpers.snapshot_tree(fake_trash)

        report_25 = measure_trash(fake_trash)
        self.assertTrue(report_25.known)
        self.assertEqual(report_25.size_bytes, 25 * BYTES_PER_GB)
        self.assertTrue(report_25.advice_recommended)
        self.assertEqual(
            report_25.status_line,
            "Trash holds 25 GB: emptying is recommended (only the owner empties it)",
        )
        self.assertEqual(helpers.snapshot_tree(fake_trash), before)

        hook_25 = measure_trash(fake_trash, size_fn=lambda _p: 25 * BYTES_PER_GB)
        self.assertTrue(hook_25.known)
        self.assertEqual(hook_25.size_bytes, 25 * BYTES_PER_GB)
        self.assertTrue(hook_25.advice_recommended)
        self.assertEqual(hook_25.status_line, report_25.status_line)

        small_trash = self.work_dir / "SmallTrash"
        small_trash.mkdir()
        _write_sparse_file(small_trash / "small.bin", 5 * BYTES_PER_GB)
        report_5 = measure_trash(small_trash)
        self.assertTrue(report_5.known)
        self.assertEqual(report_5.size_bytes, 5 * BYTES_PER_GB)
        self.assertFalse(report_5.advice_recommended)
        self.assertNotIn("emptying is recommended", report_5.status_line)
        self.assertEqual(report_5.status_line, "Trash holds 5 GB")

    def test_h5_threshold_comes_from_machine_config(self) -> None:
        machine_file = self.config_dir / "machine.toml"
        small_trash = self.work_dir / "Trash5"
        big_trash = self.work_dir / "Trash25"
        _write_sparse_file(small_trash / "a.bin", 5 * BYTES_PER_GB)
        _write_sparse_file(big_trash / "b.bin", 25 * BYTES_PER_GB)

        machine_file.write_text("trash_advice_gb = 4\n", encoding="utf-8")
        cfg_low = load_machine_config(machine_file, home=self.home)
        report_low = measure_trash(small_trash, threshold_gb=cfg_low.trash_advice_gb)
        self.assertTrue(report_low.advice_recommended)
        self.assertEqual(
            report_low.status_line,
            "Trash holds 5 GB: emptying is recommended (only the owner empties it)",
        )

        machine_file.write_text("trash_advice_gb = 30\n", encoding="utf-8")
        cfg_high = load_machine_config(machine_file, home=self.home)
        report_high = measure_trash(big_trash, threshold_gb=cfg_high.trash_advice_gb)
        self.assertFalse(report_high.advice_recommended)
        self.assertNotIn("emptying is recommended", report_high.status_line)
        self.assertEqual(report_high.status_line, "Trash holds 25 GB")

    def test_h5_unreadable_and_missing_trash_give_unknown_never_zero(self) -> None:
        unreadable = self.work_dir / "UnreadableTrash"
        unreadable.mkdir()
        os.chmod(unreadable, 0o000)
        self.addCleanup(os.chmod, unreadable, 0o700)

        nested_trash = self.work_dir / "NestedUnreadableTrash"
        sub = nested_trash / "locked"
        sub.mkdir(parents=True)
        _write_sparse_file(nested_trash / "ok.bin", 1024)
        os.chmod(sub, 0o000)
        self.addCleanup(os.chmod, sub, 0o700)

        missing = self.work_dir / "MissingTrash"

        def raising_hook(_path: Path) -> int | None:
            raise PermissionError("Operation not permitted")

        cases = [
            measure_trash(unreadable),
            measure_trash(nested_trash),
            measure_trash(missing),
            measure_trash(self.work_dir / "AnyTrash", size_fn=raising_hook),
        ]

        # When running as root (uid 0), chmod 0o000 may still be readable; skip only those fs cases if uid == 0.
        if os.geteuid() == 0:
            cases = cases[2:]

        for rep in cases:
            self.assertFalse(rep.known)
            self.assertIsNone(rep.size_bytes)
            self.assertFalse(rep.advice_recommended)
            self.assertEqual(rep.status_line, "Trash size unknown")
            self.assertNotIn("0", rep.status_line)
            payload = rep.to_dict()
            self.assertFalse(payload["known"])
            self.assertIsNone(payload["size_bytes"])
            self.assertEqual(payload["status"], "Trash size unknown")


if __name__ == "__main__":
    unittest.main()
