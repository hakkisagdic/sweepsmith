"""Tests for allowlisted command runner, lsof in-use cache, and safety engine."""

import os
from pathlib import Path
import unittest

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.config import MachineConfig, RepoConfig
from sweepsmith.engine import (
    can_descend,
    evaluate_fs_candidate,
    is_protected,
    scan_all,
)
from sweepsmith.inuse import InUseChecker, normalize_open_path, under_open
from sweepsmith.model import ActionKind, ActionSpec, Cls, Item, ScanContext, Verdict
from sweepsmith.run import DisallowedCommandError, Runner, RunResult, is_allowed_argv


class TestRunAllowlist(helpers.SandboxTestCase):
    def test_allowed_readonly_commands(self) -> None:
        allowed_cases = [
            ["git", "status", "--porcelain"],
            ["git", "-C", "/tmp/repo", "status", "--porcelain"],
            ["git", "worktree", "list", "--porcelain"],
            ["git", "rev-parse", "--verify", "HEAD"],
            ["git", "merge-base", "--is-ancestor", "HEAD", "origin/main"],
            ["git", "for-each-ref", "--format=%(refname)", "refs/heads"],
            ["git", "branch", "--list", "--merged"],
            ["git", "symbolic-ref", "--short", "HEAD"],
            ["docker", "ps", "--format", "{{json .}}"],
            ["docker", "images", "--format={{json .}}"],
            ["docker", "volume", "ls", "--format", "json"],
            ["docker", "system", "df", "--format", "json"],
            ["docker", "buildx", "du", "--format", "json"],
            ["docker", "inspect", "--format", "json", "cid"],
            ["lsof", "-nP", "-F", "n"],
            ["du", "-skP", "/tmp/x"],
            ["df", "-k", "/tmp"],
            ["ollama", "list"],
            ["mo", "--version"],
            ["mo", "clean", "--dry-run"],
        ]
        for argv in allowed_cases:
            self.assertTrue(is_allowed_argv(argv), f"expected allowlisted: {argv}")

    def test_disallowed_commands_refused(self) -> None:
        disallowed_cases = [
            [],
            ["rm", "-rf", "/tmp/x"],
            ["git", "worktree", "remove", "/tmp/wt"],
            ["git", "worktree", "prune"],
            ["git", "branch", "-D", "feature"],
            ["git", "symbolic-ref", "HEAD", "refs/heads/other"],
            ["git", "-c", "alias.st=!id", "status"],
            ["git", "checkout", "main"],
            ["docker", "ps"],
            ["docker", "rm", "cid"],
            ["docker", "system", "prune", "-f"],
            ["mo", "clean"],
            ["ollama", "rm", "llama"],
            ["sh", "-c", "echo hi"],
        ]
        runner = Runner(timeout=2.0, env=self.env)
        for argv in disallowed_cases:
            self.assertFalse(is_allowed_argv(argv), f"expected refused: {argv}")
            with self.assertRaises(DisallowedCommandError):
                runner.run(argv)

    def test_timeout_and_failure_become_unsure(self) -> None:
        env_fail = dict(self.env, FAKE_DU_EXIT="2")
        runner_fail = Runner(timeout=2.0, env=env_fail)
        res_fail = runner_fail.run(["du", "-skP", str(self.work_dir)])
        self.assertFalse(res_fail.ok)
        self.assertTrue(res_fail.unsure)
        self.assertIn("2", res_fail.reason)

        env_slow = dict(self.env, FAKE_DU_SLEEP="1.5")
        runner_slow = Runner(timeout=0.1, env=env_slow)
        res_slow = runner_slow.run(["du", "-skP", str(self.work_dir)])
        self.assertFalse(res_slow.ok)
        self.assertTrue(res_slow.unsure)
        self.assertIn("timed out", res_slow.reason)


class TestInUse(helpers.SandboxTestCase):
    def test_under_open_boundary_and_private_normalization(self) -> None:
        self.assertEqual(normalize_open_path("/private/tmp/work/"), "/tmp/work")
        open_paths = [
            "/tmp/work-other/file.txt",
            "/tmp/work.lock",
            "/private/tmp/work/sub/file.js",
        ]
        self.assertTrue(under_open("/tmp/work", open_paths))
        self.assertTrue(under_open("/private/tmp/work/sub", open_paths))
        self.assertFalse(under_open("/tmp/wo", open_paths))
        self.assertFalse(under_open("/tmp/work2", open_paths))

    def test_single_lsof_pass_cached_and_failure_is_unsure(self) -> None:
        open_file = self.tmp / "open.txt"
        target_dir = self.work_dir / "proj" / "node_modules"
        target_dir.mkdir(parents=True)
        open_file.write_text(f"{target_dir}/pkg/index.js\n", encoding="utf-8")

        calls = 0

        class CountingRunner(Runner):
            def run(self, argv, *, timeout=None, cwd=None):
                nonlocal calls
                calls += 1
                return super().run(argv, timeout=timeout, cwd=cwd)

        runner = CountingRunner(timeout=30.0, env={**self.env, "FAKE_LSOF_OPEN_FILE": str(open_file)})
        checker = InUseChecker(runner)

        s1 = checker.check(target_dir)
        s2 = checker.check(self.work_dir / "other")
        self.assertEqual(calls, 3)
        self.assertTrue(s1.in_use, s1.reason)
        self.assertFalse(s1.unsure)
        self.assertFalse(s2.in_use)
        self.assertFalse(s2.unsure)

        failing_runner = Runner(timeout=30.0, env={**self.env, "FAKE_LSOF_EXIT": "1"})
        failing_checker = InUseChecker(failing_runner)
        s_fail = failing_checker.check(target_dir)
        self.assertTrue(s_fail.unsure)
        self.assertIn("lsof", s_fail.reason)

    def test_inuse_injectable_fake_runner_and_slow_lsof_deterministic(self) -> None:
        target_dir = self.work_dir / "proj" / "node_modules"
        target_dir.mkdir(parents=True, exist_ok=True)
        test_case = self
        calls = 0
        expected_argvs = [
            ["lsof", "-nP", "-F", "n"],
            ["ps", "-ww", "-ax", "-o", "pid=,command="],
            ["lsof", "-a", "-d", "cwd", "-Fpn"],
        ]

        class FakeLsofRunner(Runner):
            def __init__(self) -> None:
                super().__init__(timeout=30.0, env=test_case.env)

            def run(self, argv, *, timeout=None, cwd=None):
                nonlocal calls
                test_case.assertTrue(is_allowed_argv(argv))
                test_case.assertEqual(list(argv), expected_argvs[calls])
                calls += 1
                stdout = f"p1234\nn{target_dir}/pkg/index.js\n" if calls == 1 else ""
                return RunResult(
                    argv=tuple(argv),
                    returncode=0,
                    stdout=stdout,
                    stderr="",
                    ok=True,
                    unsure=False,
                )

        checker = InUseChecker(FakeLsofRunner())
        s1 = checker.check(target_dir)
        s2 = checker.check(self.work_dir / "other")
        self.assertEqual(calls, 3)
        self.assertTrue(s1.in_use)
        self.assertFalse(s1.unsure)
        self.assertFalse(s2.in_use)
        self.assertFalse(s2.unsure)

        class TimedOutLsofRunner(Runner):
            def __init__(self) -> None:
                super().__init__(timeout=30.0, env=test_case.env)

            def run(self, argv, *, timeout=None, cwd=None):
                return RunResult(
                    argv=tuple(argv),
                    returncode=None,
                    stdout="",
                    stderr="",
                    ok=False,
                    unsure=True,
                    reason="lsof timed out after 2s",
                )

        s_timeout = InUseChecker(TimedOutLsofRunner()).check(target_dir)
        self.assertFalse(s_timeout.in_use)
        self.assertTrue(s_timeout.unsure)
        self.assertIn("timed out", s_timeout.reason)

        open_file = self.tmp / "open-slow.txt"
        open_file.write_text(f"{target_dir}/pkg/index.js\n", encoding="utf-8")
        slow_runner = Runner(
            timeout=30.0,
            env={
                **self.env,
                "FAKE_LSOF_OPEN_FILE": str(open_file),
                "FAKE_LSOF_SLEEP": "0.25",
            },
        )
        s_slow = InUseChecker(slow_runner).check(target_dir)
        self.assertTrue(s_slow.in_use, s_slow.reason)
        self.assertFalse(s_slow.unsure)


class TestEngine(helpers.SandboxTestCase):
    def _make_ctx(self, *, env=None, machine=None, roots=()) -> ScanContext:
        run_env = self.env if env is None else env
        runner = Runner(timeout=2.0, env=run_env)
        inuse = InUseChecker(runner)
        return ScanContext(
            roots=tuple(roots),
            rules=(),
            machine=machine or MachineConfig(),
            runner=runner,
            inuse=inuse,
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=run_env,
        )

    def test_builtin_and_machine_protected_paths(self) -> None:
        custom_protected = self.work_dir / "vault"
        protected_examples = [
            self.home / ".ssh" / "id_ed25519",
            self.home / ".zshrc",
            self.home / ".Trash" / "old.txt",
            self.home / ".codex" / "sessions",
            self.home / ".kiro" / "state",
            self.home / ".gemini" / "settings.json",
            self.home / ".config" / "app" / "credentials",
            self.home / "Library" / "Keychains" / "login.keychain-db",
            self.home / "Library" / "Application Support" / "App",
            self.work_dir / "repo" / ".git",
            self.work_dir / "repo" / ".env",
            self.work_dir / "repo" / ".env.local",
            self.state_dir / "ledger.jsonl",
            custom_protected / "notes.md",
        ]
        for p in protected_examples:
            self.assertTrue(
                is_protected(
                    p,
                    home=self.home,
                    state_dir=self.state_dir,
                    extra_protected=(custom_protected,),
                ),
                f"expected protected: {p}",
            )

        allowed_examples = [
            self.home / "Library" / "Caches" / "uv",
            self.home / "Library" / "Developer" / "Xcode" / "DerivedData",
            self.home / ".cache" / "uv",
            self.home / ".cache" / "huggingface" / "hub",
            self.work_dir / "repo" / "node_modules",
            self.work_dir / "repo" / ".venv",
        ]
        for p in allowed_examples:
            self.assertFalse(
                is_protected(
                    p,
                    home=self.home,
                    state_dir=self.state_dir,
                    extra_protected=(custom_protected,),
                ),
                f"expected scannable (not protected): {p}",
            )

        self.assertTrue(
            can_descend(
                self.home / ".cache",
                home=self.home,
                state_dir=self.state_dir,
            )
        )
        self.assertFalse(
            can_descend(
                self.home / ".ssh",
                home=self.home,
                state_dir=self.state_dir,
            )
        )

    def test_unsure_lsof_or_du_produces_keep_unsure(self) -> None:
        proj = self.work_dir / "proj"
        nm = proj / "node_modules"
        nm.mkdir(parents=True)
        ctx_bad_lsof = self._make_ctx(
            env={**self.env, "FAKE_LSOF_EXIT": "1"},
            roots=(self.work_dir,),
        )
        item_lsof = evaluate_fs_candidate(
            path=nm,
            kind="deps",
            rule_id="node-deps",
            cls=Cls.REGENERABLE,
            action=ActionSpec(ActionKind.RMTREE),
            undo="npm ci",
            prove=("not_open", "not_symlink", "inside_root", "marker_present"),
            min_age_days=7,
            min_size_mb=50,
            size_bytes=60 * 1024 * 1024,
            size_unsure_reason=None,
            item_mtime=self.now - 10 * 86400,
            marker_mtimes=(self.now - 10 * 86400,),
            owner=None,
            ctx=ctx_bad_lsof,
        )
        self.assertEqual(item_lsof.verdict, Verdict.KEEP)
        self.assertTrue(item_lsof.reason.startswith("unsure: "))

        ctx_bad_du = self._make_ctx(roots=(self.work_dir,))
        item_du = evaluate_fs_candidate(
            path=nm,
            kind="deps",
            rule_id="node-deps",
            cls=Cls.REGENERABLE,
            action=ActionSpec(ActionKind.RMTREE),
            undo="npm ci",
            prove=("not_open", "not_symlink", "inside_root", "marker_present"),
            min_age_days=7,
            min_size_mb=50,
            size_bytes=None,
            size_unsure_reason="du timed out after 0.1s",
            item_mtime=self.now - 10 * 86400,
            marker_mtimes=(self.now - 10 * 86400,),
            owner=None,
            ctx=ctx_bad_du,
        )
        self.assertEqual(item_du.verdict, Verdict.KEEP)
        self.assertTrue(item_du.reason.startswith("unsure: "))

    def test_scan_all_filters_protected_paths_from_any_provider(self) -> None:
        protected_target = self.home / ".ssh"
        protected_target.mkdir(parents=True)

        class BadProvider:
            def scan(self, ctx):
                return [
                    Item(
                        id="bad1",
                        provider="fake",
                        kind="other",
                        path=str(protected_target),
                        size_bytes=1024,
                        age_days=30.0,
                        owner=None,
                        cls=Cls.REGENERABLE,
                        verdict=Verdict.CANDIDATE,
                        reason="stale",
                        action=ActionSpec(ActionKind.RMTREE),
                        undo="",
                    )
                ]

        ctx = self._make_ctx(roots=(self.home,))
        items = scan_all(ctx, providers=[BadProvider()])
        self.assertEqual(items, [])


if __name__ == "__main__":
    unittest.main()
