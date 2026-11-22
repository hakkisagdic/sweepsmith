"""Tests: apply and purge honour --exclude-file and the machine.toml default."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith import cli
from sweepsmith.config import MachineConfig, load_machine_config
from sweepsmith.exclude import EXCLUDED_REASON

EXPECTED_REASON = "excluded by --exclude-file"


class ExcludeApplyPurgeTests(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.root = self.work_dir / "ex"
        self.projects: dict[str, Path] = {}
        for name in ("alpha", "beta", "plain"):
            proj = self.root / name
            self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
            self.write_sized_file(proj / "target" / "debug" / "a.rlib", 256, age_days=10)
            self.set_tree_age(proj, 10)
            self.projects[name] = proj
        self.common = [
            "--home", str(self.home),
            "--state-dir", str(self.state_dir),
        ]

    # helpers -----------------------------------------------------------
    def _invoke(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            try:
                rc = cli.main(argv)
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 2
        return rc, out.getvalue(), err.getvalue()

    def _make_plan(self) -> Path:
        rc, out, err = self._invoke(
            ["plan", "--root", str(self.root), "--json", *self.common]
        )
        self.assertEqual(rc, 0, err)
        plan = self.tmp / "plan.json"
        plan.write_text(out, encoding="utf-8")
        return plan

    def _write_list(self, name: str, *lines: str) -> Path:
        path = self.tmp / name
        path.write_text("# synthetic\n" + "\n".join(lines) + "\n", encoding="utf-8")
        return path

    def _apply(self, plan: Path, *extra: str) -> tuple[int, dict, str]:
        rc, out, err = self._invoke(
            [
                "apply", "--plan", str(plan), "--root", str(self.root),
                "--yes", "--json", *self.common, *extra,
            ]
        )
        payload = json.loads(out) if out.strip() else {}
        return rc, payload, err

    @staticmethod
    def _by_path(payload: dict) -> dict[str, dict]:
        return {r["path"]: r for r in payload["results"]}

    def _manifest(self) -> list[dict]:
        path = self.state_dir / "quarantine" / "manifest.jsonl"
        if not path.exists():
            return []
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def _quarantine_all(self, plan: Path) -> list[dict]:
        rc, _, err = self._apply(plan)
        self.assertEqual(rc, 0, err)
        return self._manifest()

    def _age_manifest(self, hours: float) -> None:
        """Rewrite quarantine times so every entry is `hours` old (real file, no mocks)."""
        path = self.state_dir / "quarantine" / "manifest.jsonl"
        stamp = (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = self._manifest()
        for row in rows:
            row["time"] = stamp
        path.write_text(
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8"
        )

    # apply -------------------------------------------------------------
    def test_apply_refuses_excluded_entry_and_moves_nothing_for_it(self) -> None:
        plan = self._make_plan()
        ex = self._write_list("deny.txt", "alpha")
        rc, payload, err = self._apply(plan, "--exclude-file", str(ex))
        self.assertEqual(rc, 4, err)  # existing rule: any skipped item -> 4
        results = self._by_path(payload)
        alpha_t = str(self.projects["alpha"] / "target")
        self.assertEqual(results[alpha_t]["status"], "skipped")
        self.assertEqual(results[alpha_t]["reason"], EXPECTED_REASON)
        self.assertEqual(EXCLUDED_REASON, EXPECTED_REASON)
        self.assertTrue((self.projects["alpha"] / "target" / "debug" / "a.rlib").exists())
        # the others are not affected
        self.assertFalse((self.projects["plain"] / "target").exists())
        self.assertEqual({m["original_path"] for m in self._manifest()},
                         {str(self.projects["beta"] / "target"),
                          str(self.projects["plain"] / "target")})

    def test_saved_scan_without_list_is_refused_with_list_and_moved_without(self) -> None:
        plan = self._make_plan()  # made WITHOUT the list
        before = self._manifest()
        ex = self._write_list("deny.txt", "alpha", "beta", "plain")
        rc, payload, err = self._apply(plan, "--exclude-file", str(ex))
        self.assertEqual(rc, 4, err)  # existing rule: any skipped item -> 4
        self.assertTrue(all(r["status"] == "skipped" for r in payload["results"]))
        self.assertTrue(all(r["reason"] == EXPECTED_REASON for r in payload["results"]))
        self.assertEqual(self._manifest(), before)
        for proj in self.projects.values():
            self.assertTrue((proj / "target").is_dir())

        rc, payload, err = self._apply(plan)  # same plan, no list: it moves
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self._manifest()), 3)
        self.assertFalse((self.projects["alpha"] / "target").exists())

    def test_hand_written_path_nested_under_excluded_dir_is_refused(self) -> None:
        nested = self.projects["alpha"] / "target" / "debug"
        plan = self.tmp / "hand.json"
        plan.write_text(
            json.dumps({"schema_version": 1, "plan": [{"id": "fs:hand:1", "path": str(nested)}]}),
            encoding="utf-8",
        )
        ex = self._write_list("deny.txt", str(self.projects["alpha"]))
        rc, out, _err = self._invoke(
            ["apply", "--plan", str(plan), "--root", str(self.root), "--yes", "--json",
             "--exclude-file", str(ex), *self.common]
        )
        self.assertEqual(rc, 4)
        payload = json.loads(out)
        self.assertEqual(payload["results"][0]["reason"], EXPECTED_REASON)
        self.assertTrue(nested.is_dir())
        self.assertEqual(self._manifest(), [])

    # purge -------------------------------------------------------------
    def _purge(self, *extra: str) -> tuple[int, dict, str]:
        rc, out, err = self._invoke(
            ["purge", "--older-than-hours", "1", "--i-know-purge-deletes", "--json",
             *self.common, *extra]
        )
        return rc, (json.loads(out) if out.strip() else {}), err

    def test_purge_keeps_excluded_original_and_purges_the_rest(self) -> None:
        rows = self._quarantine_all(self._make_plan())
        self._age_manifest(48)
        by_orig = {r["original_path"]: r for r in rows if r.get("event") == "quarantine"}
        alpha_o = str(self.projects["alpha"] / "target")
        beta_o = str(self.projects["beta"] / "target")
        ex = self._write_list("deny.txt", "alpha")
        rc, payload, err = self._purge("--exclude-file", str(ex))
        self.assertEqual(rc, 0, err)
        res = {r["original_path"]: r for r in payload["results"]}
        self.assertEqual(res[alpha_o]["status"], "skipped")
        self.assertEqual(res[alpha_o]["reason"], EXPECTED_REASON)
        self.assertEqual(res[beta_o]["status"], "purged")
        self.assertTrue(Path(by_orig[alpha_o]["quarantine_path"]).exists())
        self.assertFalse(Path(by_orig[beta_o]["quarantine_path"]).exists())
        events = [(r["event"], r["original_path"]) for r in self._manifest()]
        self.assertNotIn(("purge", alpha_o), events)
        self.assertIn(("purge", beta_o), events)

        # restore of the excluded original path still works
        rc, _, err = self._invoke(["restore", alpha_o, *self.common])
        self.assertEqual(rc, 0, err)
        self.assertTrue((self.projects["alpha"] / "target" / "debug" / "a.rlib").exists())

    # aliases and case --------------------------------------------------
    def _alias_entries(self) -> dict[str, str]:
        alpha = self.projects["alpha"]
        out = {"case": str(alpha.parent / "Alpha")}
        real = os.path.realpath(alpha)
        if real.startswith("/private/"):
            out["private"] = real[len("/private"):]
        else:
            out["private"] = str(alpha)
        link = self.tmp / "alias-link"
        link.symlink_to(self.root, target_is_directory=True)
        out["symlink"] = str(link / "alpha")
        return out

    def test_apply_honours_case_alias_and_symlink_entries(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("case folding is applied on macOS only")
        plan = self._make_plan()
        for kind, entry in self._alias_entries().items():
            with self.subTest(kind=kind):
                ex = self._write_list(f"deny-{kind}.txt", entry)
                _rc, payload, err = self._apply(plan, "--exclude-file", str(ex))
                res = self._by_path(payload)[str(self.projects["alpha"] / "target")]
                self.assertEqual(res["status"], "skipped", err)
                self.assertEqual(res["reason"], EXPECTED_REASON)
                self.assertTrue((self.projects["alpha"] / "target").is_dir())
                for row in self._manifest():
                    self.assertNotEqual(
                        row["original_path"], str(self.projects["alpha"] / "target")
                    )

    def test_purge_honours_case_alias_and_symlink_entries(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("case folding is applied on macOS only")
        self._quarantine_all(self._make_plan())
        self._age_manifest(48)
        alpha_o = str(self.projects["alpha"] / "target")
        for kind, entry in self._alias_entries().items():
            with self.subTest(kind=kind):
                ex = self._write_list(f"deny-{kind}.txt", entry)
                _rc, payload, err = self._purge("--exclude-file", str(ex))
                res = {r["original_path"]: r for r in payload["results"]}
                self.assertEqual(res[alpha_o]["status"], "skipped", err)
                self.assertEqual(res[alpha_o]["reason"], EXPECTED_REASON)
                qpath = next(
                    r["quarantine_path"] for r in self._manifest()
                    if r.get("event") == "quarantine" and r["original_path"] == alpha_o
                )
                self.assertTrue(Path(qpath).exists())

    # config default ----------------------------------------------------
    def test_machine_toml_exclude_file_key_is_parsed(self) -> None:
        warnings: list[str] = []
        cfg = self.tmp / "m.toml"
        cfg.write_text('exclude_file = "~/lists/deny.txt"\n', encoding="utf-8")
        machine = load_machine_config(cfg, home=self.home, warnings=warnings, warn_missing=True)
        self.assertEqual(machine.exclude_file, self.home / "lists" / "deny.txt")
        self.assertEqual(warnings, [])
        cfg.write_text("exclude_file = 5\n", encoding="utf-8")
        machine = load_machine_config(cfg, home=self.home, warnings=warnings, warn_missing=True)
        self.assertIsNone(machine.exclude_file)
        self.assertTrue(any("invalid exclude_file" in w for w in warnings))
        self.assertIsNone(MachineConfig().exclude_file)

    def test_config_default_governs_apply_and_purge_and_flag_overrides(self) -> None:
        lst = self._write_list("cfg-deny.txt", "alpha")
        cfg = self.tmp / "machine.toml"
        cfg.write_text(f'exclude_file = "{lst}"\n', encoding="utf-8")
        plan = self._make_plan()
        rc, payload, err = self._apply(plan, "--machine", str(cfg))
        self.assertEqual(rc, 4, err)  # existing rule: any skipped item -> 4
        alpha_t = str(self.projects["alpha"] / "target")
        self.assertEqual(self._by_path(payload)[alpha_t]["reason"], EXPECTED_REASON)
        self.assertTrue((self.projects["alpha"] / "target").is_dir())

        # the flag file excludes a different dir, so alpha is now allowed
        flag = self._write_list("flag-deny.txt", "beta")
        rc, payload, err = self._apply(plan, "--machine", str(cfg), "--exclude-file", str(flag))
        self.assertEqual(rc, 4, err)
        self.assertEqual(self._by_path(payload)[alpha_t]["status"], "quarantined")
        self._age_manifest(48)
        rc, payload, err = self._purge("--machine", str(cfg))
        res = {r["original_path"]: r["status"] for r in payload["results"]}
        self.assertEqual(rc, 0, err)
        self.assertEqual(res[alpha_t], "skipped")
        # flag overrides config: the config dir (alpha) is purgeable now
        rc, payload, err = self._purge("--machine", str(cfg), "--exclude-file", str(flag))
        res = {r["original_path"]: r["status"] for r in payload["results"]}
        self.assertEqual(res[alpha_t], "purged")

    def test_missing_list_exits_2_and_changes_nothing(self) -> None:
        plan = self._make_plan()
        missing = self.tmp / "nope.txt"
        snap = helpers.snapshot_tree(self.root)
        rc, _out, err = self._invoke(
            ["apply", "--plan", str(plan), "--root", str(self.root), "--yes",
             "--exclude-file", str(missing), *self.common]
        )
        self.assertEqual(rc, 2)
        self.assertIn("cannot read exclude file", err)
        self.assertEqual(helpers.snapshot_tree(self.root), snap)
        self.assertEqual(self._manifest(), [])

        rows = self._quarantine_all(plan)
        self._age_manifest(48)
        q_snap = helpers.snapshot_tree(self.state_dir / "quarantine")
        rc, _out, err = self._invoke(
            ["purge", "--older-than-hours", "1", "--i-know-purge-deletes",
             "--exclude-file", str(missing), *self.common]
        )
        self.assertEqual(rc, 2)
        self.assertIn("cannot read exclude file", err)
        self.assertEqual(helpers.snapshot_tree(self.state_dir / "quarantine"), q_snap)
        self.assertTrue(rows)

        cfg = self.tmp / "machine.toml"
        cfg.write_text(f'exclude_file = "{missing}"\n', encoding="utf-8")
        rc, _out, err = self._invoke(
            ["purge", "--older-than-hours", "1", "--i-know-purge-deletes",
             "--machine", str(cfg), *self.common]
        )
        self.assertEqual(rc, 2)
        self.assertEqual(helpers.snapshot_tree(self.state_dir / "quarantine"), q_snap)


if __name__ == "__main__":
    unittest.main()
