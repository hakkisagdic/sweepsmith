"""Acceptance and unit tests for the read-only `sweepsmith review` command."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

try:
    import fakegit
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakegit, helpers

from sweepsmith.cli import main as cli_main
from sweepsmith.config import load_machine_config

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"


def _init_git_repo(repo_dir: Path, env: dict[str, str]) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    git_env = fakegit._hermetic_git_env(Path(env["HOME"]), env)
    fakegit._run_git(("init", "-b", "main", str(repo_dir)), cwd=None, env=git_env)
    fakegit._run_git(("config", "user.name", "Test Bot"), cwd=repo_dir, env=git_env)
    fakegit._run_git(
        ("config", "user.email", "bot@example.invalid"), cwd=repo_dir, env=git_env
    )
    fakegit._run_git(("config", "commit.gpgsign", "false"), cwd=repo_dir, env=git_env)


def _git_commit_file(
    repo_dir: Path, rel_path: str, content: str, env: dict[str, str]
) -> Path:
    git_env = fakegit._hermetic_git_env(Path(env["HOME"]), env)
    target = repo_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    fakegit._run_git(("add", rel_path), cwd=repo_dir, env=git_env)
    fakegit._run_git(("commit", "-m", f"add {rel_path}"), cwd=repo_dir, env=git_env)
    return target


class TestReviewCommand(helpers.SandboxTestCase):
    def invoke_cli(
        self, argv: list[str], *, extra_env: dict[str, str] | None = None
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
                rc = exc.code if isinstance(exc.code, int) else 1
        return rc, out.getvalue(), err.getvalue()

    def test_classify_table(self) -> None:
        from sweepsmith.commands.review import classify

        cases: tuple[tuple[str, str], ...] = (
            ("run.log", "junk"),
            ("sub/app.log", "junk"),
            ("file.py.orig", "junk"),
            ("file.py.rej", "junk"),
            ("cache.tmp", "junk"),
            (".notes.md.swp", "junk"),
            ("edit.swp", "junk"),
            (".DS_Store", "junk"),
            ("nested/.DS_Store", "junk"),
            ("tmp/", "junk"),
            ("tmp", "junk"),
            ("sub/tmp/", "junk"),
            ("tmp/scratch.txt", "junk"),
            ("config.bak", "junk"),
            ("shots/", "junk"),
            ("shots", "junk"),
            (".shots/", "junk"),
            (".shots", "junk"),
            ("judge/", "junk"),
            ("judge", "junk"),
            ("judge/a.png", "junk"),
            ("screenshots/", "junk"),
            ("sub/screenshots/01.png", "junk"),
            ("file 2.txt", "junk"),
            ("folder 2", "junk"),
            ("folder 2/", "junk"),
            ("sub/report 2.pdf", "junk"),
            ("notes.md", "work"),
            ("docs/notes.md", "work"),
            ("logo.svg", "work"),
            ("acceptance/plan.md", "work"),
            ("out/", "work"),
            ("out/bundle.js", "work"),
            ("phase 2 plan.md", "work"),
            ("v2.txt", "work"),
            ("notes2.md", "work"),
            ("screenshot.png", "work"),
            ("my-shots/", "work"),
            ("", "work"),
            ("/", "work"),
        )
        for rel_path, expected in cases:
            with self.subTest(path=rel_path):
                self.assertEqual(classify(rel_path), expected)

    def test_check1_untracked_classification_and_tracked_excluded(self) -> None:
        sb = self.work_dir / "check1"
        repo = sb / "sample-repo"
        _init_git_repo(repo, self.env)
        _git_commit_file(repo, "tracked.txt", "tracked\n", self.env)
        mod_file = _git_commit_file(repo, "tracked_mod.txt", "v1\n", self.env)
        mod_file.write_text("v2 modified\n", encoding="utf-8")

        self.write_sized_file(repo / "notes.md", 2048, age_days=2)
        self.write_sized_file(repo / "run.log", 4096, age_days=2)
        self.write_sized_file(repo / "judge" / "a.png", 8192, age_days=2)
        self.write_sized_file(repo / "file 2.txt", 1024, age_days=2)

        rc, out, err = self.invoke_cli(["review", "--root", str(sb), "--json"])
        self.assertEqual(rc, 0, err)

        tool_proc = subprocess.run(
            [sys.executable, "-m", "json.tool"],
            input=out,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tool_proc.returncode, 0, tool_proc.stderr)

        payload = json.loads(out)
        self.assertEqual(
            set(payload.keys()),
            {"schema_version", "generated_at", "repos_scanned", "entries", "totals"},
        )
        self.assertEqual(payload["schema_version"], 1)
        self.assertRegex(
            payload["generated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
        )
        self.assertEqual(payload["repos_scanned"], 1)

        entries = payload["entries"]
        for entry in entries:
            self.assertEqual(
                set(entry.keys()),
                {"repo", "path", "class", "size_bytes", "age_days"},
            )
            self.assertNotIn("action", entry)
            self.assertEqual(entry["repo"], str(repo))

        by_path = {entry["path"]: entry for entry in entries}
        self.assertEqual(
            set(by_path.keys()),
            {"notes.md", "run.log", "judge/", "file 2.txt"},
        )
        self.assertEqual(by_path["notes.md"]["class"], "work")
        self.assertEqual(by_path["run.log"]["class"], "junk")
        self.assertEqual(by_path["judge/"]["class"], "junk")
        self.assertEqual(by_path["file 2.txt"]["class"], "junk")
        self.assertNotIn("tracked.txt", by_path)
        self.assertNotIn("tracked_mod.txt", by_path)

        expected_junk = sum(
            e["size_bytes"] for e in entries if e["class"] == "junk"
        )
        expected_work = sum(
            e["size_bytes"] for e in entries if e["class"] == "work"
        )
        self.assertEqual(
            payload["totals"],
            {"junk_bytes": expected_junk, "work_bytes": expected_work},
        )

        rc_txt, out_txt, err_txt = self.invoke_cli(["review", "--root", str(sb)])
        self.assertEqual(rc_txt, 0, err_txt)
        self.assertIn("read-only; no changes", out_txt)
        self.assertIn(f"Repo: {repo}", out_txt)
        self.assertIn("1 repo", out_txt)
        junk_pos = out_txt.index("[junk]")
        work_pos = out_txt.index("[work]")
        self.assertLess(junk_pos, work_pos)
        self.assertNotIn("tracked.txt", out_txt)

    def test_check2_default_and_configured_review_skip(self) -> None:
        sb = self.work_dir / "check2"
        repo = sb / "tool-repo"
        _init_git_repo(repo, self.env)
        _git_commit_file(repo, ".claude/tracked.json", "{}\n", self.env)
        _git_commit_file(repo, "tools/README.md", "tools\n", self.env)

        self.write_sized_file(repo / ".claude" / "x", 512, age_days=1)
        self.write_sized_file(repo / ".kiro" / "y", 512, age_days=1)
        self.write_sized_file(repo / ".polyctl" / "z", 512, age_days=1)
        self.write_sized_file(repo / "agent-mail" / "msg.txt", 512, age_days=1)
        self.write_sized_file(repo / ".custom-agent" / "a", 512, age_days=1)
        self.write_sized_file(repo / "tools" / "gen" / "b", 512, age_days=1)
        self.write_sized_file(repo / "tools" / "keep.txt", 512, age_days=1)
        self.write_sized_file(repo / "notes.md", 512, age_days=1)

        rc_def, out_def, err_def = self.invoke_cli(
            ["review", "--root", str(sb), "--json"]
        )
        self.assertEqual(rc_def, 0, err_def)
        def_paths = {e["path"] for e in json.loads(out_def)["entries"]}
        self.assertIn("notes.md", def_paths)
        for skipped in (".claude/x", ".kiro/", ".polyctl/", "agent-mail/"):
            self.assertNotIn(skipped, def_paths)

        machine_file = self.config_dir / "review-skip.toml"
        machine_file.write_text(
            'review_skip = [".custom-agent", "tools/gen"]\n', encoding="utf-8"
        )
        warnings: list[str] = []
        cfg = load_machine_config(machine_file, home=self.home, warnings=warnings)
        self.assertEqual(warnings, [])
        self.assertEqual(cfg.review_skip, (".custom-agent", "tools/gen"))

        rc_cfg, out_cfg, err_cfg = self.invoke_cli(
            [
                "review",
                "--root",
                str(sb),
                "--machine",
                str(machine_file),
                "--json",
            ]
        )
        self.assertEqual(rc_cfg, 0, err_cfg)
        cfg_paths = {e["path"] for e in json.loads(out_cfg)["entries"]}
        self.assertEqual(cfg_paths, {"notes.md", "tools/keep.txt"})

        for idx, bad_body in enumerate(
            (
                'review_skip = ".custom-agent"\n',
                "review_skip = [123]\n",
                'review_skip = [""]\n',
            )
        ):
            with self.subTest(bad_case=idx):
                bad_path = self.config_dir / f"bad-skip-{idx}.toml"
                bad_path.write_text(bad_body, encoding="utf-8")
                bad_warnings: list[str] = []
                bad_cfg = load_machine_config(
                    bad_path, home=self.home, warnings=bad_warnings
                )
                self.assertEqual(bad_cfg.review_skip, ())
                self.assertEqual(len(bad_warnings), 1)
                self.assertIn("review_skip", bad_warnings[0])

    def test_check3_ignored_files_and_nested_gitignore_absent(self) -> None:
        sb = self.work_dir / "check3"
        repo = sb / "ignore-repo"
        _init_git_repo(repo, self.env)
        _git_commit_file(
            repo, ".gitignore", "ignored.log\nignored_dir/\n", self.env
        )
        _git_commit_file(repo, "sub/.gitignore", "secret_cache/\n", self.env)

        self.write_sized_file(repo / "ignored.log", 2048, age_days=1)
        self.write_sized_file(repo / "ignored_dir" / "blob.bin", 4096, age_days=1)
        self.write_sized_file(
            repo / "sub" / "secret_cache" / "cached.dat", 4096, age_days=1
        )
        self.write_sized_file(repo / "keep.md", 1024, age_days=1)

        rc, out, err = self.invoke_cli(["review", "--root", str(sb), "--json"])
        self.assertEqual(rc, 0, err)
        paths = [e["path"] for e in json.loads(out)["entries"]]
        self.assertEqual(paths, ["keep.md"])

    def test_check4_sizes_match_du_sk(self) -> None:
        sb = self.work_dir / "check4"
        repo = sb / "size-repo"
        _init_git_repo(repo, self.env)
        _git_commit_file(repo, "README.md", "hello\n", self.env)

        self.write_sized_file(repo / "small.md", 3 * 1024, age_days=1)
        self.write_sized_file(repo / "run.log", 12 * 1024, age_days=1)
        self.write_sized_file(repo / "judge" / "shot1.png", 5 * 1024, age_days=1)
        self.write_sized_file(repo / "judge" / "shot2.png", 5 * 1024, age_days=1)

        rc, out, err = self.invoke_cli(["review", "--root", str(sb), "--json"])
        self.assertEqual(rc, 0, err)
        entries = json.loads(out)["entries"]
        self.assertEqual(len(entries), 3)

        for entry in entries:
            target = repo / entry["path"].rstrip("/")
            du_proc = subprocess.run(
                ["du", "-sk", str(target)],
                capture_output=True,
                text=True,
                env=self.env,
                check=True,
            )
            du_kb = int(du_proc.stdout.strip().splitlines()[-1].split()[0])
            self.assertEqual(entry["size_bytes"], du_kb * 1024)

        sys_du = shutil.which("du", path="/usr/bin:/bin")
        sys_git = shutil.which("git", path="/usr/bin:/bin")
        if sys_du and sys_git:
            with self.subTest("real_system_du"):
                sys_env = {
                    "PATH": "/usr/bin:/bin",
                    "HOME": str(self.home),
                    "TMPDIR": str(self.tmpdir),
                }
                rc_real, out_real, err_real = self.invoke_cli(
                    ["review", "--root", str(sb), "--json"], extra_env=sys_env
                )
                self.assertEqual(rc_real, 0, err_real)
                real_entries = json.loads(out_real)["entries"]
                for entry in real_entries:
                    target = repo / entry["path"].rstrip("/")
                    du_proc = subprocess.run(
                        [sys_du, "-sk", str(target)],
                        capture_output=True,
                        text=True,
                        env=sys_env,
                        check=True,
                    )
                    du_kb = int(du_proc.stdout.strip().splitlines()[-1].split()[0])
                    self.assertEqual(entry["size_bytes"], du_kb * 1024)

    def test_check5_readonly_tree_and_git_index_mtime_unchanged(self) -> None:
        sb = self.work_dir / "check5"
        repo = sb / "ro-repo"
        _init_git_repo(repo, self.env)
        _git_commit_file(repo, "tracked.txt", "tracked\n", self.env)
        self.write_sized_file(repo / "notes.md", 1024, age_days=3)
        self.write_sized_file(repo / "judge" / "a.png", 2048, age_days=3)

        index_file = repo / ".git" / "index"
        self.assertTrue(index_file.exists())
        index_mtime_before = os.lstat(index_file).st_mtime_ns
        before = helpers.snapshot_tree(sb)

        env = dict(self.env, PYTHONPATH=str(SRC_ROOT))
        for extra_args in ([], ["--json"]):
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "sweepsmith",
                    "review",
                    "--root",
                    str(sb),
                    *extra_args,
                ],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(REPO_ROOT),
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

        after = helpers.snapshot_tree(sb)
        self.assertEqual(before, after)
        self.assertEqual(os.lstat(index_file).st_mtime_ns, index_mtime_before)
        self.assertEqual(list(self.state_dir.rglob("*")), [])

    def test_check6_no_git_repos_exits_0_and_reports_0_repos(self) -> None:
        sb = self.work_dir / "check6-empty"
        self.write_sized_file(sb / "plain-dir" / "file.txt", 128, age_days=1)

        rc_txt, out_txt, err_txt = self.invoke_cli(["review", "--root", str(sb)])
        self.assertEqual(rc_txt, 0, err_txt)
        self.assertIn("0 repos", out_txt)

        rc_json, out_json, err_json = self.invoke_cli(
            ["review", "--root", str(sb), "--json"]
        )
        self.assertEqual(rc_json, 0, err_json)
        payload = json.loads(out_json)
        self.assertEqual(payload["repos_scanned"], 0)
        self.assertEqual(payload["entries"], [])
        self.assertEqual(payload["totals"], {"junk_bytes": 0, "work_bytes": 0})

    def test_discovery_worktree_nested_repo_pruned_dirs_and_protected(self) -> None:
        sb = self.work_dir / "edge-root"

        # Linked worktree under root (.git file)
        fake = fakegit.create_fake_repo(
            self.tmp / "remotes",
            "main-repo",
            home=self.home,
            base_env=self.env,
            repo_parent=sb,
        )
        wt = fake.add_worktree(sb / "wt-one", new_branch="feat-review")
        self.write_sized_file(wt / "notes.md", 1024, age_days=5.0)
        self.write_sized_file(wt / "my \"draft\" 2.txt", 1024, age_days=2.0)

        # Untracked nested git repo inside main-repo: reported once as a work dir entry
        nested = fake.repo / "nested_repo"
        _init_git_repo(nested, self.env)
        _git_commit_file(nested, "inside.txt", "nested\n", self.env)

        # Pruned dirs with hidden .git should NOT be discovered
        for pruned_name in ("node_modules", ".venv", "target", "build", "dist"):
            pruned_repo = sb / pruned_name / "hidden-repo"
            _init_git_repo(pruned_repo, self.env)
            _git_commit_file(pruned_repo, "x.txt", "x\n", self.env)
            self.write_sized_file(pruned_repo / "untracked.log", 512, age_days=1)

        # Protected sensitive dirs and machine protected dirs must be skipped
        for sens in (".ssh", ".aws", ".gnupg"):
            sens_repo = self.home / sens / "bad-repo"
            _init_git_repo(sens_repo, self.env)
            _git_commit_file(sens_repo, "k.txt", "k\n", self.env)
            self.write_sized_file(sens_repo / "leak.txt", 512, age_days=1)

        protected_repo = sb / "protected-repo"
        _init_git_repo(protected_repo, self.env)
        _git_commit_file(protected_repo, "p.txt", "p\n", self.env)
        self.write_sized_file(protected_repo / "secret.txt", 512, age_days=1)

        machine_file = self.config_dir / "prot.toml"
        machine_file.write_text(
            f'protected = ["{protected_repo}"]\n', encoding="utf-8"
        )

        rc, out, err = self.invoke_cli(
            [
                "review",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--machine",
                str(machine_file),
                "--root",
                str(sb),
                "--root",
                str(self.home / ".ssh"),
                "--root",
                str(self.home / ".aws"),
                "--root",
                str(self.home / ".gnupg"),
                "--json",
            ]
        )
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["repos_scanned"], 2)

        by_repo_path = {(e["repo"], e["path"]): e for e in payload["entries"]}
        self.assertIn((str(fake.repo), "nested_repo/"), by_repo_path)
        self.assertEqual(
            by_repo_path[(str(fake.repo), "nested_repo/")]["class"], "work"
        )

        wt_notes = by_repo_path[(str(wt), "notes.md")]
        self.assertEqual(wt_notes["class"], "work")
        self.assertGreaterEqual(wt_notes["age_days"], 4.5)
        self.assertLessEqual(wt_notes["age_days"], 5.5)

        wt_quote = by_repo_path[(str(wt), 'my "draft" 2.txt')]
        self.assertEqual(wt_quote["class"], "junk")

        repos_seen = {e["repo"] for e in payload["entries"]}
        self.assertNotIn(str(protected_repo), repos_seen)
        self.assertNotIn(str(nested), repos_seen)
        for sens in (".ssh", ".aws", ".gnupg"):
            self.assertNotIn(str(self.home / sens / "bad-repo"), repos_seen)


if __name__ == "__main__":
    unittest.main()
