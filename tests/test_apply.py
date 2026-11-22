"""Acceptance and unit tests for `sweepsmith apply` and reversible quarantine."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import io
import json
import os
import shutil
import unittest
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
from sweepsmith.model import ScanContext, make_item_id
from sweepsmith.quarantine import apply_plan, load_plan_entries
from sweepsmith.rules import load_default_rules
from sweepsmith.run import Runner

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
MiB = 1024 * 1024


class TestApplyCommand(helpers.SandboxTestCase):
    def invoke_cli(
        self,
        argv: list[str],
        *,
        extra_env: dict[str, str] | None = None,
        stdin_text: str | None = None,
    ) -> tuple[int, str, str]:
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        out = io.StringIO()
        err = io.StringIO()
        stdin_ctx = (
            mock.patch("sys.stdin", new=io.StringIO(stdin_text))
            if stdin_text is not None
            else contextlib.nullcontext()
        )
        with (
            mock.patch.dict(os.environ, env, clear=True),
            stdin_ctx,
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

    def _init_cold_git_repo(
        self,
        repo_dir: Path,
        *,
        age_days: float,
    ) -> Path:
        self._require_git()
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
        self.set_mtime_age(repo_dir / ".gitignore", age_days)
        fakegit._run_git(("add", ".gitignore"), cwd=repo_dir, env=git_env)
        fakegit._run_git(("commit", "-m", "add gitignore"), cwd=repo_dir, env=git_env)
        return repo_dir

    def _commit_cold_file(
        self,
        repo_dir: Path,
        rel_path: str,
        content: str,
        *,
        age_days: float,
        message: str,
    ) -> Path:
        ts = self.now - (age_days * 86400.0)
        git_env = fakegit._hermetic_git_env(self.home, self.env)
        ts_str = f"@{int(ts)} +0000"
        git_env["GIT_AUTHOR_DATE"] = ts_str
        git_env["GIT_COMMITTER_DATE"] = ts_str
        target = repo_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.set_mtime_age(target, age_days)
        fakegit._run_git(("add", rel_path), cwd=repo_dir, env=git_env)
        fakegit._run_git(("commit", "-m", message), cwd=repo_dir, env=git_env)
        return target

    def _make_cold_node_repo(
        self,
        root: Path,
        name: str,
        *,
        size_bytes: int = 51 * MiB,
        age_days: float = 20.0,
    ) -> Path:
        repo_dir = self._init_cold_git_repo(root / name, age_days=age_days)
        self._commit_cold_file(
            repo_dir,
            "package.json",
            '{"name": "sample"}\n',
            age_days=age_days,
            message="add package.json",
        )
        self._commit_cold_file(
            repo_dir,
            "src/app.js",
            "export const value = 1;\n",
            age_days=age_days,
            message="add tracked source",
        )
        self.write_sized_file(
            repo_dir / "node_modules" / "pkg" / "bundle.bin",
            size_bytes,
            age_days=age_days,
        )
        self.set_tree_age(repo_dir, age_days)
        return repo_dir

    def _make_cold_rust_repo(
        self,
        root: Path,
        name: str,
        *,
        size_bytes: int = 6 * MiB,
        age_days: float = 20.0,
    ) -> Path:
        repo_dir = self._init_cold_git_repo(root / name, age_days=age_days)
        self._commit_cold_file(
            repo_dir,
            "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\n',
            age_days=age_days,
            message="add Cargo.toml",
        )
        self.write_sized_file(
            repo_dir / "target" / "debug" / "artifact.bin",
            size_bytes,
            age_days=age_days,
        )
        self.set_tree_age(repo_dir, age_days)
        return repo_dir

    def _plan_to_file(
        self,
        scan_root: Path,
        filename: str = "plan.json",
        *,
        extra_args: list[str] | None = None,
    ) -> tuple[Path, dict[str, object]]:
        argv = ["plan", "--root", str(scan_root), "--json", *(extra_args or [])]
        rc, out, err = self.invoke_cli(argv)
        self.assertEqual(rc, 0, err)
        plan_path = self.tmpdir / filename
        plan_path.write_text(out, encoding="utf-8")
        return plan_path, json.loads(out)

    def _read_jsonl(self, path: Path) -> list[dict[str, object]]:
        if not path.exists():
            return []
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_check1_dry_run_default_makes_no_changes_and_lists_move(self) -> None:
        scan_root = self.work_dir / "check1"
        repo_dir = self._make_cold_node_repo(scan_root, "old-app", size_bytes=51 * MiB)
        nm = repo_dir / "node_modules"
        plan_path, plan_data = self._plan_to_file(scan_root)
        self.assertEqual(plan_data["total_items"], 1)

        before = helpers.snapshot_tree(scan_root)

        rc, out, err = self.invoke_cli(
            ["apply", "--plan", str(plan_path), "--root", str(scan_root)]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn(str(nm), out)
        self.assertIn("quarantine", out.lower())
        self.assertIn("dry-run", out.lower())
        self.assertEqual(before, helpers.snapshot_tree(scan_root))
        self.assertEqual(list(self.state_dir.rglob("*")), [])

        # Piped stdin via `--plan -` also works in dry-run without touching anything
        rc_stdin, out_stdin, err_stdin = self.invoke_cli(
            ["apply", "--plan", "-", "--root", str(scan_root)],
            stdin_text=plan_path.read_text(encoding="utf-8"),
        )
        self.assertEqual(rc_stdin, 0, err_stdin)
        self.assertIn(str(nm), out_stdin)
        self.assertEqual(before, helpers.snapshot_tree(scan_root))
        self.assertEqual(list(self.state_dir.rglob("*")), [])

    def test_check2_apply_yes_moves_to_quarantine_and_writes_manifest_and_ledger(self) -> None:
        scan_root = self.work_dir / "check2"
        repo_dir = self._make_cold_node_repo(scan_root, "old-app", size_bytes=51 * MiB)
        nm = repo_dir / "node_modules"
        plan_path, plan_data = self._plan_to_file(scan_root)
        planned_size = plan_data["plan"][0]["size_bytes"]

        rc, out, err = self.invoke_cli(
            ["apply", "--plan", str(plan_path), "--root", str(scan_root), "--yes"]
        )
        self.assertEqual(rc, 0, err)
        self.assertFalse(nm.exists())
        self.assertIn("quarantined", out.lower())

        manifest_path = self.state_dir / "quarantine" / "manifest.jsonl"
        rows = self._read_jsonl(manifest_path)
        self.assertEqual(len(rows), 1)
        rec = rows[0]
        self.assertEqual(rec["event"], "quarantine")
        self.assertRegex(str(rec["id"]), r"^\d{8}-\d{6}/1$")
        self.assertEqual(rec["original_path"], str(nm))
        self.assertEqual(rec["size_bytes"], planned_size)
        self.assertEqual(rec["rule_id"], "node-deps")
        self.assertEqual(rec["rebuild"], "npm ci")
        self.assertTrue(str(rec["time"]).endswith("Z"))

        q_dest = Path(str(rec["quarantine_path"]))
        self.assertEqual(q_dest, self.state_dir / "quarantine" / str(rec["id"]))
        self.assertTrue((q_dest / "pkg" / "bundle.bin").is_file())
        self.assertEqual((q_dest / "pkg" / "bundle.bin").stat().st_size, 51 * MiB)

        ledger_rows = self._read_jsonl(self.state_dir / "ledger.jsonl")
        self.assertEqual(len(ledger_rows), 1)
        self.assertEqual(ledger_rows[0]["kind"], "apply")
        self.assertEqual(ledger_rows[0]["object"], str(nm))
        self.assertEqual(ledger_rows[0]["manifest_id"], rec["id"])

    def test_check5_open_item_between_plan_and_apply_is_skipped_exit_4(self) -> None:
        scan_root = self.work_dir / "check5"
        repo_dir = self._make_cold_node_repo(scan_root, "open-app", size_bytes=51 * MiB)
        nm = repo_dir / "node_modules"
        open_file = nm / "pkg" / "bundle.bin"
        plan_path, _ = self._plan_to_file(scan_root)

        before = helpers.snapshot_tree(scan_root)
        rc, out, err = self.invoke_cli(
            ["apply", "--plan", str(plan_path), "--root", str(scan_root), "--yes"],
            extra_env={"FAKE_LSOF_OPEN_PATHS": str(open_file)},
        )
        self.assertEqual(rc, 4, err)
        self.assertIn("skipped", out.lower())
        self.assertIn("in use", out.lower())
        self.assertEqual(before, helpers.snapshot_tree(scan_root))
        self.assertFalse((self.state_dir / "quarantine" / "manifest.jsonl").exists())

    def test_check6_edited_plan_tracked_file_or_outside_root_refused(self) -> None:
        scan_root = self.work_dir / "check6"
        repo_dir = self._make_cold_node_repo(scan_root, "tamper-app", size_bytes=51 * MiB)
        tracked_src = repo_dir / "src" / "app.js"
        outside_file = self.tmp / "outside-dir" / "important.txt"
        self.write_sized_file(outside_file, 2048, age_days=30)

        _plan_path, plan_data = self._plan_to_file(scan_root)
        template = dict(plan_data["plan"][0])

        tracked_with_forged_id = dict(template)
        tracked_with_forged_id["path"] = str(tracked_src)
        tracked_with_forged_id["id"] = make_item_id("fs", "deps", str(tracked_src))

        tracked_with_orig_id = dict(template)
        tracked_with_orig_id["path"] = str(tracked_src)

        outside_entry = dict(template)
        outside_entry["path"] = str(outside_file)
        outside_entry["id"] = make_item_id("fs", "deps", str(outside_file))

        rel_escape_entry = dict(template)
        rel_escape_entry["path"] = "../outside-dir/important.txt"

        tampered = dict(plan_data)
        tampered["plan"] = [
            tracked_with_forged_id,
            tracked_with_orig_id,
            outside_entry,
            rel_escape_entry,
        ]
        tampered_plan = self.tmpdir / "tampered-plan.json"
        tampered_plan.write_text(json.dumps(tampered), encoding="utf-8")

        before_repo = helpers.snapshot_tree(scan_root)
        rc, out, err = self.invoke_cli(
            ["apply", "--plan", str(tampered_plan), "--root", str(scan_root), "--yes"]
        )
        self.assertEqual(rc, 4, err)
        self.assertIn("not a candidate", out.lower())
        self.assertIn("outside scan roots", out.lower())
        self.assertEqual(before_repo, helpers.snapshot_tree(scan_root))
        self.assertTrue(tracked_src.is_file())
        self.assertTrue(outside_file.is_file())
        self.assertFalse((self.state_dir / "quarantine" / "manifest.jsonl").exists())

    def test_check7_max_gb_stops_after_first_item_and_uses_fresh_size(self) -> None:
        scan_root = self.work_dir / "check7"
        repo_a = self._make_cold_rust_repo(scan_root, "app-a", size_bytes=6 * MiB)
        repo_b = self._make_cold_rust_repo(scan_root, "app-b", size_bytes=6 * MiB)
        plan_path, plan_data = self._plan_to_file(scan_root)
        self.assertEqual(plan_data["total_items"], 2)

        rc, out, err = self.invoke_cli(
            [
                "apply",
                "--plan",
                str(plan_path),
                "--root",
                str(scan_root),
                "--yes",
                "--max-gb",
                "0.01",
            ]
        )
        self.assertEqual(rc, 4, err)
        self.assertIn("max-gb", out.lower())
        self.assertIn("stopped", out.lower())
        self.assertFalse((repo_a / "target").exists())
        self.assertTrue((repo_b / "target").exists())

        rows = self._read_jsonl(self.state_dir / "quarantine" / "manifest.jsonl")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["original_path"], str(repo_a / "target"))

        # Forged tiny size_bytes in plan JSON must not bypass fresh size check against max-gb
        repo_c = self._make_cold_rust_repo(scan_root, "app-c", size_bytes=15 * MiB)
        plan_c_path, plan_c = self._plan_to_file(scan_root, "plan-c.json")
        target_c = str(repo_c / "target")
        for entry in plan_c["plan"]:
            if entry["path"] == target_c:
                entry["size_bytes"] = 1
        plan_c["plan"] = [e for e in plan_c["plan"] if e["path"] == target_c]
        plan_c_path.write_text(json.dumps(plan_c), encoding="utf-8")

        rc_c, out_c, err_c = self.invoke_cli(
            [
                "apply",
                "--plan",
                str(plan_c_path),
                "--root",
                str(scan_root),
                "--yes",
                "--max-gb",
                "0.01",
            ]
        )
        self.assertEqual(rc_c, 4, err_c)
        self.assertIn("max-gb", out_c.lower())
        self.assertTrue((repo_c / "target").exists())

    def test_skips_authored_and_command_items_and_moves_regenerable_quarantine_rule(self) -> None:
        scan_root = self.work_dir / "classes-and-actions"
        # Authored item (`scratchpad` rule has class="authored", action="quarantine")
        scratch = scan_root / "scratchpad"
        self.write_sized_file(scratch / "notes.md", 4096, age_days=5)
        self.set_tree_age(scratch, 5)

        # Command item (`uv-cache` rule has class="regenerable", action=["uv", "cache", "prune"])
        uv_cache = self.home / ".cache" / "uv"
        self.write_sized_file(uv_cache / "archive.bin", 55 * MiB, age_days=14)
        self.set_tree_age(self.home / ".cache", 14)

        # Custom rule with class="regenerable" and action="quarantine"
        rules_file = self.config_dir / "custom-rules.toml"
        rules_file.write_text(
            load_default_rules_plus_regen_quarantine(),
            encoding="utf-8",
        )
        regen_q = scan_root / "regen-q"
        self.write_sized_file(regen_q / "cache.bin", 2048, age_days=10)
        self.set_tree_age(regen_q, 10)

        plan_path, plan_data = self._plan_to_file(
            scan_root,
            "mixed-plan.json",
            extra_args=["--root", str(self.home / ".cache"), "--rules", str(rules_file)],
        )
        planned_paths = {e["path"] for e in plan_data["plan"]}
        self.assertEqual(planned_paths, {str(scratch), str(uv_cache), str(regen_q)})

        rc, out, err = self.invoke_cli(
            [
                "apply",
                "--plan",
                str(plan_path),
                "--root",
                str(scan_root),
                "--root",
                str(self.home / ".cache"),
                "--rules",
                str(rules_file),
                "--yes",
            ]
        )
        self.assertEqual(rc, 4, err)
        self.assertIn("authored", out.lower())
        self.assertIn("command actions not supported", out.lower())
        self.assertTrue(scratch.exists())
        self.assertTrue(uv_cache.exists())
        self.assertFalse(regen_q.exists())

        rows = self._read_jsonl(self.state_dir / "quarantine" / "manifest.jsonl")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["original_path"], str(regen_q))
        self.assertEqual(rows[0]["action"], "quarantine")

    def test_symlink_race_and_missing_item_and_cross_volume_and_lockfile(self) -> None:
        scan_root = self.work_dir / "races"
        repo_sym = self._make_cold_node_repo(scan_root, "sym-app", size_bytes=51 * MiB)
        repo_gone = self._make_cold_node_repo(scan_root, "gone-app", size_bytes=51 * MiB)
        repo_xdev = self._make_cold_node_repo(scan_root, "xdev-app", size_bytes=51 * MiB)
        plan_path, _ = self._plan_to_file(scan_root, "race-plan.json")

        # Replace sym-app/node_modules with a symlink after planning
        real_target = self.tmpdir / "symlink-target"
        real_target.mkdir()
        (real_target / "keep.txt").write_text("do not move\n", encoding="utf-8")
        shutil.rmtree(repo_sym / "node_modules")
        (repo_sym / "node_modules").symlink_to(real_target)

        # Remove gone-app/node_modules after planning
        shutil.rmtree(repo_gone / "node_modules")

        # Test cross-volume check via dev_of injection (xdev-app stays intact, never copied)
        entries = load_plan_entries(plan_path.read_text(encoding="utf-8"))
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

        def fake_dev_of(p: Path) -> int:
            return 200 if str(p).startswith(str(self.state_dir)) else 100

        res = apply_plan(entries, ctx=ctx, yes=True, dev_of=fake_dev_of)
        self.assertEqual(res.exit_code, 4)
        reasons = {Path(r.path).parent.name: r.reason for r in res.results}
        self.assertIn("symlink", reasons["sym-app"])
        self.assertIn("no longer exists", reasons["gone-app"])
        self.assertIn("cross-volume", reasons["xdev-app"])
        self.assertTrue((real_target / "keep.txt").is_file())
        self.assertTrue((repo_xdev / "node_modules").is_dir())

        # Also verify EXDEV raised by os.rename is handled gracefully without copying
        xdev_only = [e for e in entries if Path(e.path).parent.name == "xdev-app"]
        with mock.patch("sweepsmith.quarantine.os.rename", side_effect=OSError(errno.EXDEV, "cross-device")):
            res_exdev = apply_plan(xdev_only, ctx=ctx, yes=True)
        self.assertEqual(res_exdev.exit_code, 4)
        self.assertIn("cross-volume", res_exdev.results[0].reason)
        self.assertTrue((repo_xdev / "node_modules").is_dir())

        # Also verify symlink inside an ancestor directory under root is rejected
        sym_parent = scan_root / "sym-parent"
        sym_parent.mkdir()
        (sym_parent / "linked-proj").symlink_to(repo_xdev)
        forged_under_sym = load_plan_entries(
            json.dumps(
                {
                    "schema_version": 1,
                    "plan": [
                        {
                            "id": make_item_id("fs", "deps", str(sym_parent / "linked-proj" / "node_modules")),
                            "path": str(sym_parent / "linked-proj" / "node_modules"),
                        }
                    ],
                }
            )
        )
        res_sym_parent = apply_plan(forged_under_sym, ctx=ctx, yes=True)
        self.assertEqual(res_sym_parent.exit_code, 4)
        self.assertIn("symlink", res_sym_parent.results[0].reason)

        # Verify lockfile contention refuses with exit 1 and moves nothing
        lock_file = self.state_dir / "quarantine.lock"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with lock_file.open("a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                rc_lock, _, err_lock = self.invoke_cli(
                    [
                        "apply",
                        "--plan",
                        str(plan_path),
                        "--root",
                        str(scan_root),
                        "--yes",
                    ]
                )
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        self.assertEqual(rc_lock, 1)
        self.assertIn("lock", err_lock.lower())
        self.assertTrue((repo_xdev / "node_modules").is_dir())

    def test_bad_args_return_exit_2(self) -> None:
        bad_json = self.tmpdir / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")

        cases = [
            ["apply"],
            ["apply", "--plan", str(self.tmpdir / "missing.json")],
            ["apply", "--plan", str(bad_json)],
            ["apply", "--plan", str(bad_json), "--max-gb", "0"],
            ["apply", "--plan", str(bad_json), "--max-gb", "-5"],
            ["apply", "--plan", str(bad_json), "--max-gb", "nan"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                rc, _, err = self.invoke_cli(argv)
                self.assertEqual(rc, 2)
                self.assertTrue(err.strip())


def load_default_rules_plus_regen_quarantine() -> str:
    default_toml = (
        SRC_ROOT / "sweepsmith" / "rules" / "default.toml"
    ).read_text(encoding="utf-8")
    extra = """

[[rule]]
id = "custom-regen-quarantine"
provider = "fs"
find = { name = "regen-q", type = "dir", kind = "caches" }
class = "regenerable"
prove = ["not_open", "not_symlink", "inside_root"]
min_age_days = 1
min_size_mb = 0
action = "quarantine"
rebuild = "rebuild-q"
"""
    return default_toml + extra


if __name__ == "__main__":
    unittest.main()
