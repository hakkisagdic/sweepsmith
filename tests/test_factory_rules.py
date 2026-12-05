"""Tests for the optional agent-factory rule pack and name-based `--rules` selection."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import unittest
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.cli import main as cli_main
from sweepsmith.rules import load_default_rules, resolve_rules

REPO_ROOT = Path(__file__).resolve().parent.parent
PACK = REPO_ROOT / "src" / "sweepsmith" / "rules" / "agent-factory.toml"


class TestFactoryRules(helpers.SandboxTestCase):
    def invoke(self, argv: list[str], *, extra_env: dict[str, str] | None = None):
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        out, err = io.StringIO(), io.StringIO()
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

    def _machine(self, factory_root: Path | None) -> Path:
        path = self.config_dir / "machine.toml"
        body = ""
        if factory_root is not None:
            body = f'factory_artifact_roots = ["{factory_root}"]\n'
        path.write_text(body, encoding="utf-8")
        return path

    def _scan(self, root: Path, machine: Path, cmd: str = "scan", extra_env=None):
        rc, out, err = self.invoke(
            [cmd, "--root", str(root), "--machine", str(machine),
             "--rules", "agent-factory", "--json"],
            extra_env=extra_env,
        )
        self.assertEqual(rc, 0, err)
        return json.loads(out)

    def _all_items(self, payload: dict) -> list[dict]:
        found: list[dict] = []

        def walk(node):
            if isinstance(node, dict):
                if "path" in node and "verdict" in node:
                    found.append(node)
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(payload)
        return found

    def _by_path(self, payload: dict) -> dict[str, dict]:
        return {it["path"]: it for it in self._all_items(payload)}

    # K1
    def test_pack_loads_by_name_for_scan_and_plan(self) -> None:
        res = resolve_rules("agent-factory")
        self.assertEqual(res.errors, ())
        self.assertEqual(
            {r.id for r in res.rules},
            {"factory-pytest-temp", "factory-vitest-temp", "factory-run-artifacts"},
        )
        root = self.work_dir / "scanroot"
        root.mkdir()
        machine = self._machine(None)
        for cmd in ("scan", "plan"):
            rc, _, err = self.invoke(
                [cmd, "--root", str(root), "--machine", str(machine),
                 "--rules", "agent-factory", "--json"]
            )
            self.assertEqual(rc, 0, err)

    def test_default_rules_do_not_include_pack(self) -> None:
        ids = {r.id for r in load_default_rules().rules}
        self.assertFalse(any(i.startswith("factory-") for i in ids))

    def test_unknown_name_and_broken_file_exit_2(self) -> None:
        root = self.work_dir / "r"
        root.mkdir()
        broken = self.tmp / "broken.toml"
        broken.write_text("[[rule]\nid = ", encoding="utf-8")
        for cmd in ("scan", "plan"):
            for spec in ("no-such-pack", str(broken)):
                rc, _, err = self.invoke([cmd, "--root", str(root), "--rules", spec])
                self.assertEqual(rc, 2, (cmd, spec, err))
                self.assertTrue(err.strip())

    # K2
    def test_without_roots_setting_no_candidates_and_reason_shown(self) -> None:
        root = self.work_dir / "factory"
        run = root / "run-old"
        self.write_sized_file(run / "log.txt", 100, age_days=20)
        self.set_tree_age(run, 20)
        payload = self._scan(root, self._machine(None))
        self.assertNotIn(str(run), self._by_path(payload))
        self.assertIn("factory_artifact_roots", json.dumps(payload["warnings"]))

    # K3
    def test_run_folders_by_age_and_open_files(self) -> None:
        root = self.work_dir / "factory"
        old = root / "run-old"
        new = root / "run-new"
        busy = root / "run-busy"
        for d, age in ((old, 15), (new, 3), (busy, 15)):
            self.write_sized_file(d / "out.log", 100, age_days=age)
            self.set_tree_age(d, age)
        machine = self._machine(root)
        payload = self._scan(
            root, machine, extra_env={"FAKE_LSOF_OPEN_PATHS": str(busy / "out.log")}
        )
        items = self._by_path(payload)
        self.assertEqual(items[str(old)]["verdict"], "candidate")
        self.assertEqual(items[str(old)]["action"]["kind"], "quarantine")
        self.assertEqual(items[str(old)]["cls"], "authored")
        self.assertNotEqual(items.get(str(new), {}).get("verdict"), "candidate")
        self.assertEqual(items[str(busy)]["verdict"], "keep")
        self.assertIn("in use", items[str(busy)]["reason"])

    def test_run_rule_ignores_nested_folders(self) -> None:
        root = self.work_dir / "factory"
        nested = root / "run-x" / "inner"
        self.write_sized_file(nested / "f", 10, age_days=30)
        self.set_tree_age(root / "run-x", 30)
        items = self._by_path(self._scan(root, self._machine(root)))
        self.assertNotIn(str(nested), items)

    def test_test_framework_temp_old_candidate_new_kept(self) -> None:
        root = self.work_dir / "tmp"
        old = root / "pytest-of-someone"
        new = root / "vitest-abc"
        self.write_sized_file(old / "a", 10, age_days=3)
        self.set_tree_age(old, 3)
        self.write_sized_file(new / "a", 10, age_days=0.1)
        items = self._by_path(self._scan(root, self._machine(None)))
        self.assertEqual(items[str(old)]["verdict"], "candidate")
        self.assertNotEqual(items.get(str(new), {}).get("verdict"), "candidate")

    def test_root_outside_scan_roots_warns(self) -> None:
        root = self.work_dir / "scan"
        root.mkdir()
        other = self.work_dir / "elsewhere"
        other.mkdir()
        payload = self._scan(root, self._machine(other))
        self.assertIn("not inside any scan root", json.dumps(payload["warnings"]))

    # K4
    def test_pack_has_no_personal_paths(self) -> None:
        text = PACK.read_text(encoding="utf-8")
        self.assertNotIn("/Users/", text)
        self.assertNotIn("/home/", text)
        self.assertIsNone(re.search(r"~/|hakki", text, re.IGNORECASE))

    # K5
    def test_scan_with_pack_changes_nothing(self) -> None:
        root = self.work_dir / "factory"
        old = root / "run-old"
        self.write_sized_file(old / "out.log", 100, age_days=20)
        self.set_tree_age(old, 20)
        before = helpers.snapshot_tree(root)
        self._scan(root, self._machine(root))
        self.assertEqual(helpers.snapshot_tree(root), before)


if __name__ == "__main__":
    unittest.main()
