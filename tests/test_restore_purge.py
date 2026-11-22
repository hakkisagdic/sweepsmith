"""Acceptance and unit tests for `sweepsmith restore` and gated `sweepsmith purge`."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import io
import json
import os
import shutil
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

try:
    import fakegit
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakegit, helpers

from sweepsmith.cli import main as cli_main
from sweepsmith.config import MachineConfig
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ScanContext
from sweepsmith.quarantine import (
    PurgeDisabledError,
    apply_plan,
    load_plan_entries,
    purge_quarantine,
)
from sweepsmith.rules import load_default_rules
from sweepsmith.run import Runner

MiB = 1024 * 1024


def _tree_checksum(root: Path) -> list[tuple[str, str, str]]:
    """Capture deterministic (rel_path, kind, digest_or_target) for a directory tree."""
    records: list[tuple[str, str, str]] = []
    stack = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            p = Path(entry.path)
            rel = p.relative_to(root).as_posix()
            if entry.is_symlink():
                records.append((rel, "link", os.readlink(p)))
            elif entry.is_dir(follow_symlinks=False):
                records.append((rel, "dir", ""))
                stack.append(p)
            else:
                digest = hashlib.sha256(p.read_bytes()).hexdigest()
                records.append((rel, "file", digest))
    records.sort()
    return records


class TestRestoreAndPurge(helpers.SandboxTestCase):
    def invoke_cli(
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
            try:
                rc = cli_main(argv)
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 2
        return rc, out.getvalue(), err.getvalue()

    def _require_git(self) -> None:
        if not shutil.which("git", path=self.env["PATH"]):
            self.skipTest("git binary is missing")

    def _make_cold_node_repo(
        self,
        root: Path,
        name: str,
        *,
        size_bytes: int = 51 * MiB,
        age_days: float = 20.0,
    ) -> Path:
        self._require_git()
        repo_dir = root / name
        repo_dir.mkdir(parents=True, exist_ok=True)
        ts = self.now - (age_days * 86400.0)
        git_env = fakegit._hermetic_git_env(self.home, self.env)
        ts_str = f"@{int(ts)} +0000"
        git_env["GIT_AUTHOR_DATE"] = ts_str
        git_env["GIT_COMMITTER_DATE"] = ts_str
        fakegit._run_git(("init", "-b", "main", str(repo_dir)), cwd=None, env=git_env)
        fakegit._run_git(("config", "user.name", "Test Bot"), cwd=repo_dir, env=git_env)
        fakegit._run_git(
            ("config", "user.email", "bot@example.invalid"), cwd=repo_dir, env=git_env
        )
        fakegit._run_git(("config", "commit.gpgsign", "false"), cwd=repo_dir, env=git_env)
        (repo_dir / ".gitignore").write_text(fakegit.DEFAULT_GITIGNORE, encoding="utf-8")
        (repo_dir / "package.json").write_text('{"name": "sample"}\n', encoding="utf-8")
        self.set_mtime_age(repo_dir / ".gitignore", age_days)
        self.set_mtime_age(repo_dir / "package.json", age_days)
        fakegit._run_git(
            ("add", ".gitignore", "package.json"), cwd=repo_dir, env=git_env
        )
        fakegit._run_git(("commit", "-m", "initial commit"), cwd=repo_dir, env=git_env)

        self.write_sized_file(
            repo_dir / "node_modules" / "pkg" / "bundle.bin",
            size_bytes,
            age_days=age_days,
        )
        (repo_dir / "node_modules" / "pkg" / "index.js").write_text(
            "module.exports = { ok: true };\n", encoding="utf-8"
        )
        self.write_sized_file(
            repo_dir / "node_modules" / ".bin" / "cli.sh",
            128,
            age_days=age_days,
            fill_byte=b"z",
        )
        self.set_tree_age(repo_dir, age_days)
        return repo_dir

    def _quarantine_repo(
        self,
        scan_root: Path,
        name: str,
        *,
        when: datetime | None = None,
    ) -> tuple[Path, str]:
        repo_dir = self._make_cold_node_repo(scan_root, name, size_bytes=51 * MiB)
        rc_plan, out_plan, err_plan = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--json"]
        )
        self.assertEqual(rc_plan, 0, err_plan)
        entries = load_plan_entries(out_plan)
        runner = Runner(env=self.env)
        ctx = ScanContext(
            roots=(scan_root,),
            rules=load_default_rules().rules,
            machine=MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner, home=self.home, roots=(scan_root,)),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
        )
        target_path = str(repo_dir / "node_modules")
        selected = [e for e in entries if e.path == target_path]
        self.assertEqual(len(selected), 1)
        clock = (lambda: when) if when is not None else (lambda: datetime.now(UTC))
        res = apply_plan(selected, ctx=ctx, yes=True, now=clock)
        self.assertEqual(res.exit_code, 0)
        manifest_id = res.results[0].manifest_id
        assert manifest_id is not None
        return repo_dir, manifest_id

    def _read_jsonl(self, path: Path) -> list[dict[str, object]]:
        if not path.exists():
            return []
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_check3_restore_byte_identical_and_second_restore_refuses(self) -> None:
        scan_root = self.work_dir / "restore-root"
        repo_dir = self._make_cold_node_repo(scan_root, "app-one", size_bytes=51 * MiB)
        nm = repo_dir / "node_modules"
        expected_checksum = _tree_checksum(nm)

        rc_plan, out_plan, err_plan = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--json"]
        )
        self.assertEqual(rc_plan, 0, err_plan)
        plan_file = self.tmpdir / "restore-plan.json"
        plan_file.write_text(out_plan, encoding="utf-8")

        rc_apply, _, err_apply = self.invoke_cli(
            ["apply", "--plan", str(plan_file), "--root", str(scan_root), "--yes"]
        )
        self.assertEqual(rc_apply, 0, err_apply)
        self.assertFalse(nm.exists())

        manifest_rows = self._read_jsonl(self.state_dir / "quarantine" / "manifest.jsonl")
        manifest_id = str(manifest_rows[0]["id"])

        # First restore puts tree back byte-identical
        rc_res1, out_res1, err_res1 = self.invoke_cli(["restore", manifest_id])
        self.assertEqual(rc_res1, 0, err_res1)
        self.assertIn(str(nm), out_res1)
        self.assertTrue(nm.is_dir())
        self.assertEqual(_tree_checksum(nm), expected_checksum)

        manifest_after = self._read_jsonl(self.state_dir / "quarantine" / "manifest.jsonl")
        self.assertEqual([r["event"] for r in manifest_after], ["quarantine", "restore"])
        ledger_after = self._read_jsonl(self.state_dir / "ledger.jsonl")
        self.assertEqual([r["kind"] for r in ledger_after], ["apply", "restore"])

        # Second restore refuses because target already exists
        rc_res2, _, err_res2 = self.invoke_cli(["restore", manifest_id])
        self.assertEqual(rc_res2, 1)
        self.assertIn("exists", err_res2.lower())
        self.assertEqual(_tree_checksum(nm), expected_checksum)

        # Restore by original path also works and refuses if parent dir is missing
        _, id_by_path = self._quarantine_repo(scan_root, "app-two")
        nm_two = scan_root / "app-two" / "node_modules"
        rc_path, out_path, err_path = self.invoke_cli(["restore", str(nm_two)])
        self.assertEqual(rc_path, 0, err_path)
        self.assertIn(id_by_path, out_path)
        self.assertTrue(nm_two.is_dir())

        _, id_missing_parent = self._quarantine_repo(scan_root, "app-three")
        shutil.rmtree(scan_root / "app-three")
        rc_noparent, _, err_noparent = self.invoke_cli(["restore", id_missing_parent])
        self.assertEqual(rc_noparent, 1)
        self.assertIn("parent directory", err_noparent.lower())

        # Multiple active entries sharing the same original path refuse path-based restore
        t1 = datetime(2026, 11, 20, 8, 0, 0, tzinfo=UTC)
        t2 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC)
        repo_dup, id_dup1 = self._quarantine_repo(scan_root, "app-dup", when=t1)
        self.write_sized_file(
            repo_dup / "node_modules" / "pkg" / "bundle.bin",
            51 * MiB,
            age_days=20,
        )
        self.set_tree_age(repo_dup / "node_modules", 20)
        rc_plan2, out_plan2, err_plan2 = self.invoke_cli(
            ["plan", "--root", str(scan_root), "--json"]
        )
        self.assertEqual(rc_plan2, 0, err_plan2)
        entries_dup2 = [
            e
            for e in load_plan_entries(out_plan2)
            if e.path == str(repo_dup / "node_modules")
        ]
        ctx_dup = ScanContext(
            roots=(scan_root,),
            rules=load_default_rules().rules,
            machine=MachineConfig(),
            runner=Runner(env=self.env),
            inuse=InUseChecker(Runner(env=self.env), home=self.home, roots=(scan_root,)),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
        )
        res_dup2 = apply_plan(entries_dup2, ctx=ctx_dup, yes=True, now=lambda: t2)
        self.assertEqual(res_dup2.exit_code, 0)
        id_dup2 = res_dup2.results[0].manifest_id
        assert id_dup2 is not None

        rc_ambig, _, err_ambig = self.invoke_cli(
            ["restore", str(repo_dup / "node_modules")]
        )
        self.assertEqual(rc_ambig, 1)
        self.assertIn(id_dup1, err_ambig)
        self.assertIn(id_dup2, err_ambig)

    def test_check4_purge_fake_clock_47h_keeps_and_49h_removes(self) -> None:
        scan_root = self.work_dir / "purge-clock-root"
        t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=UTC)
        _, manifest_id = self._quarantine_repo(scan_root, "clock-app", when=t0)
        q_entry_dir = self.state_dir / "quarantine" / manifest_id
        self.assertTrue(q_entry_dir.is_dir())

        # At 47h: removes nothing
        res_47 = purge_quarantine(
            state_dir=self.state_dir,
            older_than_hours=48,
            enabled=True,
            home=self.home,
            now=lambda: t0 + timedelta(hours=47),
        )
        self.assertTrue(res_47.ok)
        self.assertEqual(res_47.purged_items, ())
        self.assertTrue(q_entry_dir.is_dir())
        rows_47 = self._read_jsonl(self.state_dir / "quarantine" / "manifest.jsonl")
        self.assertEqual([r["event"] for r in rows_47], ["quarantine"])

        # At 49h: removes entry, cleans empty batch dir, writes purge records
        res_49 = purge_quarantine(
            state_dir=self.state_dir,
            older_than_hours=48,
            enabled=True,
            home=self.home,
            now=lambda: t0 + timedelta(hours=49),
        )
        self.assertTrue(res_49.ok)
        self.assertEqual(len(res_49.purged_items), 1)
        self.assertEqual(res_49.purged_items[0].manifest_id, manifest_id)
        self.assertFalse(q_entry_dir.exists())
        self.assertFalse(q_entry_dir.parent.exists())

        rows_49 = self._read_jsonl(self.state_dir / "quarantine" / "manifest.jsonl")
        self.assertEqual([r["event"] for r in rows_49], ["quarantine", "purge"])
        self.assertEqual(rows_49[1]["id"], manifest_id)
        self.assertEqual(rows_49[1]["older_than_hours"], 48.0)

        ledger_49 = self._read_jsonl(self.state_dir / "ledger.jsonl")
        self.assertEqual([r["kind"] for r in ledger_49], ["apply", "purge"])
        self.assertEqual(ledger_49[1]["manifest_id"], manifest_id)

        # CLI test: older backdated entry removed, newer entry kept
        old_time = datetime.now(UTC) - timedelta(hours=49)
        fresh_time = datetime.now(UTC) - timedelta(hours=1)
        _, old_id = self._quarantine_repo(scan_root, "cli-old", when=old_time)
        _, fresh_id = self._quarantine_repo(scan_root, "cli-fresh", when=fresh_time)

        rc_cli, out_cli, err_cli = self.invoke_cli(
            ["purge", "--older-than-hours", "48", "--i-know-purge-deletes", "--json"]
        )
        self.assertEqual(rc_cli, 0, err_cli)
        payload = json.loads(out_cli)
        self.assertEqual(payload["purged_count"], 1)
        self.assertFalse((self.state_dir / "quarantine" / old_id).exists())
        self.assertTrue((self.state_dir / "quarantine" / fresh_id).exists())

    def test_check8_purge_disabled_by_default_and_gated(self) -> None:
        scan_root = self.work_dir / "purge-gate-root"
        old_time = datetime.now(UTC) - timedelta(hours=72)
        _, manifest_id = self._quarantine_repo(scan_root, "gated-app", when=old_time)
        q_entry_dir = self.state_dir / "quarantine" / manifest_id
        self.assertTrue(q_entry_dir.is_dir())

        # Direct API call with enabled=False raises PurgeDisabledError
        with self.assertRaises(PurgeDisabledError):
            purge_quarantine(
                state_dir=self.state_dir,
                older_than_hours=48,
                enabled=False,
                home=self.home,
            )
        self.assertTrue(q_entry_dir.is_dir())

        # Default CLI without machine.toml or --i-know-purge-deletes exits 2 and removes nothing
        rc_off, _, err_off = self.invoke_cli(["purge", "--older-than-hours", "48"])
        self.assertEqual(rc_off, 2)
        self.assertIn("disabled", err_off.lower())
        self.assertTrue(q_entry_dir.is_dir())
        rows_after_off = self._read_jsonl(self.state_dir / "quarantine" / "manifest.jsonl")
        self.assertEqual([r["event"] for r in rows_after_off], ["quarantine"])

        # Invalid purge_enabled value stays disabled (exits 2)
        bad_cfg = self.config_dir / "bad-purge.toml"
        bad_cfg.write_text('purge_enabled = "true"\n', encoding="utf-8")
        rc_bad, _, _ = self.invoke_cli(
            ["purge", "--older-than-hours", "48", "--machine", str(bad_cfg)]
        )
        self.assertEqual(rc_bad, 2)
        self.assertTrue(q_entry_dir.is_dir())

        # Explicit machine.toml purge_enabled = true allows purge
        on_cfg = self.config_dir / "on-purge.toml"
        on_cfg.write_text("purge_enabled = true\n", encoding="utf-8")
        rc_on, out_on, err_on = self.invoke_cli(
            ["purge", "--older-than-hours", "48", "--machine", str(on_cfg)]
        )
        self.assertEqual(rc_on, 0, err_on)
        self.assertIn("purged", out_on.lower())
        self.assertFalse(q_entry_dir.exists())

        # Explicit --i-know-purge-deletes overrides purge_enabled = false
        _, manifest_id2 = self._quarantine_repo(scan_root, "gated-app-2", when=old_time)
        off_cfg = self.config_dir / "off-purge.toml"
        off_cfg.write_text("purge_enabled = false\n", encoding="utf-8")
        rc_flag, _, err_flag = self.invoke_cli(
            [
                "purge",
                "--older-than-hours",
                "48",
                "--machine",
                str(off_cfg),
                "--i-know-purge-deletes",
            ]
        )
        self.assertEqual(rc_flag, 0, err_flag)
        self.assertFalse((self.state_dir / "quarantine" / manifest_id2).exists())

    def test_check9_purge_outside_quarantine_dir_refused(self) -> None:
        outside_file = self.tmp / "outside-precious.txt"
        outside_file.write_text("keep me safe\n", encoding="utf-8")
        outside_dir = self.tmp / "outside-folder"
        outside_dir.mkdir()
        (outside_dir / "data.txt").write_text("important\n", encoding="utf-8")

        bad_dirs = [
            "/",
            str(self.tmp),
            str(self.state_dir),
            str(self.state_dir / "quarantine" / ".."),
        ]
        for bad_dir in bad_dirs:
            with self.subTest(bad_dir=bad_dir):
                rc, _, err = self.invoke_cli(
                    [
                        "purge",
                        "--older-than-hours",
                        "48",
                        "--i-know-purge-deletes",
                        "--dir",
                        bad_dir,
                    ]
                )
                self.assertEqual(rc, 1)
                self.assertIn("outside quarantine", err.lower())
                self.assertTrue(outside_file.is_file())
                self.assertTrue((outside_dir / "data.txt").is_file())

        # Symlink --dir pointing outside quarantine is also refused
        sym_dir = self.state_dir / "quarantine" / "link-out"
        sym_dir.parent.mkdir(parents=True, exist_ok=True)
        sym_dir.symlink_to(outside_dir)
        rc_sym, _, err_sym = self.invoke_cli(
            [
                "purge",
                "--older-than-hours",
                "48",
                "--i-know-purge-deletes",
                "--dir",
                str(sym_dir),
            ]
        )
        self.assertEqual(rc_sym, 1)
        self.assertIn("symlink", err_sym.lower())
        self.assertTrue((outside_dir / "data.txt").is_file())
        os.unlink(sym_dir)

        # Tampered manifest pointing outside quarantine or via symlink is refused without deleting
        q_dir = self.state_dir / "quarantine"
        batch_dir = q_dir / "20261118-000000"
        batch_dir.mkdir(parents=True, exist_ok=True)
        sym_entry = batch_dir / "2"
        sym_entry.symlink_to(outside_dir)

        manifest_path = q_dir / "manifest.jsonl"
        manifest_path.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "event": "quarantine",
                            "id": "../../outside-folder",
                            "original_path": str(outside_dir),
                            "quarantine_path": str(outside_dir),
                            "size_bytes": 100,
                            "rule_id": "fake",
                            "time": "2026-11-18T00:00:00Z",
                            "rebuild": "",
                        }
                    ),
                    json.dumps(
                        {
                            "event": "quarantine",
                            "id": "20261118-000000/1",
                            "original_path": str(outside_file),
                            "quarantine_path": str(outside_file),
                            "size_bytes": 100,
                            "rule_id": "fake",
                            "time": "2026-11-18T00:00:00Z",
                            "rebuild": "",
                        }
                    ),
                    json.dumps(
                        {
                            "event": "quarantine",
                            "id": "20261118-000000/2",
                            "original_path": str(outside_dir),
                            "quarantine_path": str(sym_entry),
                            "size_bytes": 100,
                            "rule_id": "fake",
                            "time": "2026-11-18T00:00:00Z",
                            "rebuild": "",
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        rc_tamper, out_tamper, _ = self.invoke_cli(
            ["purge", "--older-than-hours", "48", "--i-know-purge-deletes"]
        )
        self.assertEqual(rc_tamper, 1)
        self.assertIn("refused", out_tamper.lower())
        self.assertTrue(outside_file.is_file())
        self.assertTrue((outside_dir / "data.txt").is_file())

    def test_lockfile_and_bad_args_for_restore_and_purge(self) -> None:
        scan_root = self.work_dir / "lock-root"
        old_time = datetime.now(UTC) - timedelta(hours=72)
        _, manifest_id = self._quarantine_repo(scan_root, "lock-app", when=old_time)

        lock_file = self.state_dir / "quarantine.lock"
        with lock_file.open("a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                rc_r, _, err_r = self.invoke_cli(["restore", manifest_id])
                rc_p, _, err_p = self.invoke_cli(
                    ["purge", "--older-than-hours", "48", "--i-know-purge-deletes"]
                )
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

        self.assertEqual(rc_r, 1)
        self.assertIn("lock", err_r.lower())
        self.assertEqual(rc_p, 1)
        self.assertIn("lock", err_p.lower())

        bad_cases = [
            ["restore"],
            ["restore", "   "],
            ["purge", "--older-than-hours", "-1", "--i-know-purge-deletes"],
            ["purge", "--older-than-hours", "nan", "--i-know-purge-deletes"],
        ]
        for argv in bad_cases:
            with self.subTest(argv=argv):
                rc_bad, _, err_bad = self.invoke_cli(argv)
                self.assertEqual(rc_bad, 2)
                self.assertTrue(err_bad.strip())


if __name__ == "__main__":
    unittest.main()
