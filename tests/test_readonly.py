"""Tests for CLI read-only guarantees (K1, K3) and static source checks."""

import ast
import json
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


class TestReadOnlyAndCli(helpers.SandboxTestCase):
    def test_k1_cli_scan_json_and_text_in_isolated_subprocess(self) -> None:
        scan_root = self.work_dir / "cli-root"
        proj = scan_root / "rust-sample"
        self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(proj / "target" / "debug" / "lib.rlib", 4096, age_days=10)
        self.set_tree_age(proj, 10)

        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text(
            '[temp_prefixes]\n"acme-*" = "worker-a"\n', encoding="utf-8"
        )
        stale_tmp = scan_root / "acme-scratch"
        self.write_sized_file(stale_tmp / "temp.txt", 1024, age_days=3)
        self.set_tree_age(stale_tmp, 3)

        before = helpers.snapshot_tree(scan_root)

        env = dict(self.env, PYTHONPATH=str(SRC_ROOT))
        proc_json = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "scan",
                "--root",
                str(scan_root),
                "--machine",
                str(machine_file),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        self.assertEqual(payload["schema_version"], 1)
        self.assertIn("totals_by_category", payload)
        self.assertIn("totals_by_class", payload)
        self.assertEqual(payload["summary"]["candidate_items"], 2)

        proc_text = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "scan",
                "--root",
                str(scan_root),
                "--machine",
                str(machine_file),
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc_text.returncode, 0, proc_text.stderr)
        self.assertIn("Totals by category", proc_text.stdout)
        self.assertIn("Totals by class", proc_text.stdout)
        self.assertIn("worker-a", proc_text.stdout)

        # K3: exact mtime, ctime, and inode preserved
        after = helpers.snapshot_tree(scan_root)
        self.assertEqual(before, after)

        # K3: without --save, state_dir remains completely empty
        self.assertEqual(list(self.state_dir.rglob("*")), [])

    def test_k3_cli_plan_leaves_sandbox_and_state_dir_untouched(self) -> None:
        scan_root = self.work_dir / "plan-readonly-root"
        proj = scan_root / "rust-sample"
        self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(proj / "target" / "debug" / "lib.rlib", 4096, age_days=10)
        self.set_tree_age(proj, 10)

        before = helpers.snapshot_tree(scan_root)

        env = dict(self.env, PYTHONPATH=str(SRC_ROOT))
        proc_text = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "plan",
                "--root",
                str(scan_root),
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc_text.returncode, 0, proc_text.stderr)
        self.assertIn(str(proj / "target"), proc_text.stdout)
        self.assertIn("cargo build", proc_text.stdout)

        proc_json = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "plan",
                "--root",
                str(scan_root),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["total_items"], 1)

        after = helpers.snapshot_tree(scan_root)
        self.assertEqual(before, after)
        self.assertEqual(list(self.state_dir.rglob("*")), [])

    def test_k3_save_flag_writes_snapshot_only_under_state_dir(self) -> None:
        scan_root = self.work_dir / "save-root"
        scan_root.mkdir()
        self.write_sized_file(scan_root / "Cargo.toml", 16, age_days=10)
        self.write_sized_file(scan_root / "target" / "a.bin", 1024, age_days=10)
        self.set_tree_age(scan_root, 10)

        env = dict(self.env, PYTHONPATH=str(SRC_ROOT))
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "scan",
                "--root",
                str(scan_root),
                "--state-dir",
                str(self.state_dir),
                "--save",
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        snapshots = list((self.state_dir / "scans").glob("*.json"))
        self.assertEqual(len(snapshots), 1)
        saved = json.loads(snapshots[0].read_text(encoding="utf-8"))
        self.assertEqual(saved["schema_version"], 1)

    def test_k3_static_no_mutating_calls_or_subprocess_leaks_in_src(self) -> None:
        forbidden_calls = {
            ("os", "remove"),
            ("os", "unlink"),
            ("os", "rmdir"),
            ("shutil", "rmtree"),
            ("shutil", "move"),
            ("os", "rename"),
            ("os", "replace"),
        }
        always_forbidden_tokens = (
            "os.remove",
            "shutil.move",
            "os.replace",
        )
        quarantine_only_tokens = (
            "os.unlink",
            "os.rmdir",
            "shutil.rmtree",
            "os.rename",
        )
        quarantine_rel = "sweepsmith/quarantine.py"

        src_files = sorted(SRC_ROOT.rglob("*"))
        self.assertTrue(src_files)

        trash_word_exempt = {
            "sweepsmith/config.py",
            "sweepsmith/trashinfo.py",
            "sweepsmith/history.py",
            "sweepsmith/commands/history.py",
            "sweepsmith/commands/alarm.py",
            "sweepsmith/gitstate.py",
            "sweepsmith/providers/git.py",
            # Suggestions name the Trash to the reader and read `trash_cmd`; they hold no mover.
            "sweepsmith/answers.py",
            "sweepsmith/messages.py",
            "sweepsmith/neversuggest.py",
            "sweepsmith/proposals.py",
            "sweepsmith/suggest.py",
            "sweepsmith/commands/answer.py",
            "sweepsmith/commands/suggest.py",
        }

        for path in src_files:
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            rel_posix = path.relative_to(SRC_ROOT).as_posix()
            if rel_posix not in trash_word_exempt:
                self.assertNotIn(
                    "trash",
                    text.lower(),
                    f"forbidden substring found in {path}",
                )
            self.assertNotIn(
                "/usr/bin/trash",
                text.lower(),
                f"forbidden mover path found in {path}",
            )
            self.assertNotIn(
                "trash.sh",
                text.lower(),
                f"forbidden mover script found in {path}",
            )
            for token in always_forbidden_tokens:
                self.assertNotIn(token, text, f"forbidden token {token} in {path}")
            if rel_posix != quarantine_rel:
                for token in quarantine_only_tokens:
                    self.assertNotIn(token, text, f"forbidden token {token} in {path}")

            if path.suffix != ".py":
                continue

            tree = ast.parse(text, filename=str(path))
            self._check_ast_node(
                tree,
                path=path,
                rel_posix=rel_posix,
                quarantine_rel=quarantine_rel,
                forbidden_calls=forbidden_calls,
            )

    def _check_ast_node(
        self,
        node: ast.AST,
        *,
        path: Path,
        rel_posix: str,
        quarantine_rel: str,
        forbidden_calls: set[tuple[str, str]],
        func_name: str | None = None,
    ) -> None:
        current_func = (
            node.name
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            else func_name
        )
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    self.assertEqual(
                        path.name,
                        "run.py",
                        f"only run.py may import subprocess, found in {path}",
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.module == "subprocess":
                self.assertEqual(
                    path.name,
                    "run.py",
                    f"only run.py may import from subprocess, found in {path}",
                )
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            pair = (node.value.id, node.attr)
            if pair in forbidden_calls:
                if rel_posix == quarantine_rel:
                    if pair == ("os", "rename"):
                        pass
                    elif pair in {
                        ("shutil", "rmtree"),
                        ("os", "unlink"),
                        ("os", "rmdir"),
                    }:
                        if current_func is None or not current_func.startswith(
                            ("_purge_", "purge")
                        ):
                            self.fail(
                                f"mutating call {pair} outside purge function in {path}: {current_func}"
                            )
                    else:
                        self.fail(f"forbidden attribute {pair} in {path}")
                else:
                    self.fail(f"forbidden attribute {pair} in {path}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            is_os_mod = (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
            )
            if not is_os_mod and node.func.attr in {"unlink", "rmdir", "rename"}:
                self.fail(f"forbidden Path method .{node.func.attr}() in {path}")
            if (
                not is_os_mod
                and node.func.attr == "replace"
                and len(node.args) == 1
                and not node.keywords
            ):
                self.fail(f"forbidden Path.replace() in {path}")

        for child in ast.iter_child_nodes(node):
            self._check_ast_node(
                child,
                path=path,
                rel_posix=rel_posix,
                quarantine_rel=quarantine_rel,
                forbidden_calls=forbidden_calls,
                func_name=current_func,
            )

    def test_k3_scan_plan_and_dryrun_apply_remain_readonly(self) -> None:
        for cmd_name in ("scan.py", "plan.py"):
            cmd_path = SRC_ROOT / "sweepsmith" / "commands" / cmd_name
            tree = ast.parse(cmd_path.read_text(encoding="utf-8"), filename=str(cmd_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn("quarantine", alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn("quarantine", node.module)

        scan_root = self.work_dir / "ro-apply-root"
        proj = scan_root / "rust-sample"
        self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(proj / "target" / "debug" / "lib.rlib", 4096, age_days=10)
        self.set_tree_age(proj, 10)

        before = helpers.snapshot_tree(scan_root)
        env = dict(self.env, PYTHONPATH=str(SRC_ROOT))

        scan_proc = subprocess.run(
            [sys.executable, "-m", "sweepsmith", "scan", "--root", str(scan_root), "--json"],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(scan_proc.returncode, 0, scan_proc.stderr)

        plan_proc = subprocess.run(
            [sys.executable, "-m", "sweepsmith", "plan", "--root", str(scan_root), "--json"],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(plan_proc.returncode, 0, plan_proc.stderr)
        plan_file = self.tmpdir / "readonly-plan.json"
        plan_file.write_text(plan_proc.stdout, encoding="utf-8")

        apply_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "apply",
                "--plan",
                str(plan_file),
                "--root",
                str(scan_root),
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(apply_proc.returncode, 0, apply_proc.stderr)
        self.assertIn(str(proj / "target"), apply_proc.stdout)
        self.assertIn("dry-run", apply_proc.stdout.lower())

        after = helpers.snapshot_tree(scan_root)
        self.assertEqual(before, after)
        self.assertEqual(list(self.state_dir.rglob("*")), [])


if __name__ == "__main__":
    unittest.main()
