"""Tests for allowlisted command runner, lsof in-use cache, and safety engine."""

import unicodedata
import unittest
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.config import MachineConfig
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
            ["git", "check-ignore", "-q", "--", "node_modules"],
            ["git", "-C", "/tmp/repo", "check-ignore", "-q", "--", "packages/web/node_modules"],
            ["git", "log", "-1", "--format=%ct"],
            ["git", "-C", "/tmp/repo", "log", "-1", "--format=%ct"],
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
            ["git", "check-ignore", "--stdin"],
            ["git", "check-ignore", "-q", "--stdin"],
            ["git", "check-ignore", "-v", "--", "node_modules"],
            ["git", "check-ignore", "-q", "node_modules"],
            ["git", "check-ignore", "-q", "--"],
            ["git", "check-ignore", "-q", "--", "a", "b"],
            ["git", "-c", "core.excludesFile=/tmp/x", "check-ignore", "-q", "--", "node_modules"],
            ["git", "log"],
            ["git", "log", "-1"],
            ["git", "log", "-1", "--format=%s"],
            ["git", "log", "-1", "--format=%ct", "-p"],
            ["git", "-n", "1", "log", "--format=%ct"],
            ["git", "-c", "core.pager=cat", "log", "-1", "--format=%ct"],
            ["docker", "ps"],
            ["docker", "rm", "cid"],
            ["docker", "system", "prune", "-f"],
            ["mo", "clean"],
            ["mo", "--version"],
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
            ["ps", "-ww", "-A", "-o", "pid=,command="],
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

    def test_explicit_dot_folder_root_scannable_while_sensitive_and_non_root_protected(
        self,
    ) -> None:
        dot_root = self.home / ".lane-store" / "wt"
        custom_vault = dot_root / "vault"
        roots = (dot_root,)

        # Inside explicit dot-folder root -> scannable
        self.assertFalse(
            is_protected(
                dot_root / "w1" / "node_modules",
                home=self.home,
                state_dir=self.state_dir,
                extra_protected=(custom_vault,),
                roots=roots,
            )
        )
        self.assertTrue(
            can_descend(
                dot_root / "w1",
                home=self.home,
                state_dir=self.state_dir,
                extra_protected=(custom_vault,),
                roots=roots,
            )
        )

        # Ancestor container of explicit dot-folder root stays protected for items,
        # but allows descending when walking from home toward the explicit root.
        self.assertTrue(
            is_protected(
                self.home / ".lane-store",
                home=self.home,
                state_dir=self.state_dir,
                roots=roots,
            )
        )
        self.assertTrue(
            can_descend(
                self.home / ".lane-store",
                home=self.home,
                state_dir=self.state_dir,
                roots=roots,
            )
        )

        # Sibling dot-folder not under explicit roots remains protected & non-descendable
        self.assertTrue(
            is_protected(
                self.home / ".other-dot" / "node_modules",
                home=self.home,
                state_dir=self.state_dir,
                roots=roots,
            )
        )
        self.assertFalse(
            can_descend(
                self.home / ".other-dot",
                home=self.home,
                state_dir=self.state_dir,
                roots=roots,
            )
        )

        # Passing home itself as root does NOT lift the dot-folder / Library blanket
        for p in (
            dot_root / "w1" / "node_modules",
            self.home / ".zshrc",
            self.home / "Library" / "Application Support" / "App",
        ):
            self.assertTrue(
                is_protected(
                    p,
                    home=self.home,
                    state_dir=self.state_dir,
                    roots=(self.home,),
                ),
                f"expected protected under home root: {p}",
            )

        # Sensitive segments stay protected even when passed directly as or inside roots
        sensitive_cases = [
            (self.home / ".ssh" / "id", (self.home / ".ssh",), self.home / ".ssh"),
            (self.home / ".gnupg" / "secring.gpg", (self.home / ".gnupg",), self.home / ".gnupg"),
            (self.home / ".aws" / "credentials", (self.home / ".aws",), self.home / ".aws"),
            (
                self.home / ".lane-store" / ".env",
                (self.home / ".lane-store",),
                self.home / ".lane-store" / ".env",
            ),
            (
                self.home / ".lane-store" / ".env.local",
                (self.home / ".lane-store",),
                self.home / ".lane-store" / ".env.local",
            ),
            (dot_root / "w1" / ".git", (dot_root,), dot_root / "w1" / ".git"),
            (
                self.home / "Library" / "Keychains" / "login.keychain-db",
                (self.home / "Library" / "Keychains",),
                self.home / "Library" / "Keychains",
            ),
            (
                self.home / ".config" / "sweepsmith" / "machine.toml",
                (self.home / ".config" / "sweepsmith",),
                self.home / ".config" / "sweepsmith",
            ),
            (
                self.home / ".config" / "sweepsmith" / "machine.toml",
                (self.home / ".config",),
                self.home / ".config" / "sweepsmith",
            ),
            (
                self.home / ".config" / "app" / "credentials.json",
                (self.home / ".config",),
                self.home / ".config" / "app" / "credentials.json",
            ),
        ]
        for target, case_roots, descend_target in sensitive_cases:
            self.assertTrue(
                is_protected(
                    target,
                    home=self.home,
                    state_dir=self.state_dir,
                    roots=case_roots,
                ),
                f"expected sensitive path protected: {target}",
            )
            self.assertFalse(
                can_descend(
                    descend_target,
                    home=self.home,
                    state_dir=self.state_dir,
                    roots=case_roots,
                ),
                f"expected non-descendable sensitive target: {descend_target}",
            )

        # Direct evaluation of sensitive paths returns keep ("protected path")
        for target, case_roots in (
            (self.home / ".ssh" / "id", (self.home / ".ssh",)),
            (self.home / ".lane-store" / ".env", (self.home / ".lane-store",)),
        ):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("placeholder", encoding="utf-8")
            ctx = self._make_ctx(roots=case_roots)
            evaluated = evaluate_fs_candidate(
                path=target,
                kind="other",
                rule_id=None,
                cls=Cls.REGENERABLE,
                action=ActionSpec(ActionKind.RMTREE),
                undo="",
                prove=("not_open", "not_symlink", "inside_root"),
                min_age_days=0.0,
                min_size_mb=0.0,
                size_bytes=1024,
                size_unsure_reason=None,
                item_mtime=self.now - 30 * 86400,
                marker_mtimes=(),
                owner=None,
                ctx=ctx,
            )
            self.assertEqual(evaluated.verdict, Verdict.KEEP)
            self.assertEqual(evaluated.reason, "protected path")

        # Machine extra_protected overrides explicit dot-folder root
        self.assertTrue(
            is_protected(
                custom_vault / "notes.md",
                home=self.home,
                state_dir=self.state_dir,
                extra_protected=(custom_vault,),
                roots=roots,
            )
        )
        self.assertFalse(
            can_descend(
                custom_vault,
                home=self.home,
                state_dir=self.state_dir,
                extra_protected=(custom_vault,),
                roots=roots,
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

    def test_protected_folder_is_protected_under_every_spelling_a_mac_accepts(self) -> None:
        kept = self.home / "Work" / unicodedata.normalize("NFC", "Önbellek Şeyi")
        for spelled in (str(kept).lower(), str(kept).upper(), unicodedata.normalize("NFD", str(kept))):
            self.assertTrue(
                is_protected(
                    kept / "part", home=self.home, state_dir=self.state_dir, extra_protected=(Path(spelled),)
                ),
                spelled,
            )
        self.assertFalse(
            is_protected(
                kept.with_name("Onbellek Seyi"), home=self.home, state_dir=self.state_dir,
                extra_protected=(kept,),
            )
        )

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

    def test_a_provider_that_raises_is_recorded_and_the_scan_goes_on(self) -> None:
        class Raising:
            name = "raising"

            def scan(self, ctx):
                raise RuntimeError("secret-looking message with /some/path")

        class Fine:
            name = "fine"

            def scan(self, ctx):
                return [
                    Item(
                        id="ok1",
                        provider="fine",
                        kind="other",
                        path=str(self.home_path),
                        size_bytes=1,
                        age_days=1.0,
                        owner=None,
                        cls=Cls.REGENERABLE,
                        verdict=Verdict.KEEP,
                        reason="x",
                        action=ActionSpec(ActionKind.REPORT),
                        undo="",
                    )
                ]

        fine = Fine()
        fine.home_path = self.work_dir / "fine-item"
        ctx = self._make_ctx(roots=(self.home,))
        items = scan_all(ctx, providers=[Raising(), fine])
        self.assertEqual([it.id for it in items], ["ok1"])
        self.assertEqual(ctx.warnings, ["provider_error: raising: RuntimeError"])


if __name__ == "__main__":
    unittest.main()
