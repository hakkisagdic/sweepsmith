"""Tests for project activity tiers, git-ignore proof, and schema compatibility."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import time
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

try:
    import fakegit
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakegit, helpers

from sweepsmith import activity, cli
from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ActionKind, ActionSpec, ScanContext, Verdict
from sweepsmith.providers.fs import FsProvider
from sweepsmith.rules import load_default_rules
from sweepsmith.run import Runner, RunResult

MiB = 1024 * 1024


class TestActivityTiersAndGitIgnore(helpers.SandboxTestCase):
    def _require_git(self) -> None:
        git_bin = shutil.which("git", path=self.env["PATH"])
        if not git_bin:
            self.skipTest("git binary is missing")
        self.assertFalse(
            Path(git_bin).is_relative_to(self.bin_dir),
            f"sandbox PATH unexpectedly shadows git: {git_bin}",
        )
        self.assertFalse((self.bin_dir / "git").exists())

    def _git_env(self, *, commit_ts: float | None = None) -> dict[str, str]:
        env = fakegit._hermetic_git_env(self.home, self.env)
        if commit_ts is not None:
            ts_str = f"@{int(commit_ts)} +0000"
            env["GIT_AUTHOR_DATE"] = ts_str
            env["GIT_COMMITTER_DATE"] = ts_str
        return env

    def _init_git_repo(
        self,
        repo_dir: Path,
        *,
        gitignore: str | None = None,
        commit_age_days: float = 20.0,
    ) -> None:
        self._require_git()
        repo_dir.mkdir(parents=True, exist_ok=True)
        ts = self.now - (commit_age_days * 86400.0)
        git_env = self._git_env(commit_ts=ts)
        fakegit._run_git(("init", "-b", "main", str(repo_dir)), cwd=None, env=git_env)
        fakegit._run_git(("config", "user.name", "Test Bot"), cwd=repo_dir, env=git_env)
        fakegit._run_git(
            ("config", "user.email", "bot@example.invalid"), cwd=repo_dir, env=git_env
        )
        fakegit._run_git(("config", "commit.gpgsign", "false"), cwd=repo_dir, env=git_env)
        if gitignore is not None:
            self._commit_file(
                repo_dir,
                ".gitignore",
                gitignore,
                age_days=commit_age_days,
                message="add gitignore",
            )

    def _commit_file(
        self,
        repo_dir: Path,
        rel_path: str,
        content: str,
        *,
        age_days: float,
        message: str | None = None,
    ) -> Path:
        ts = self.now - (age_days * 86400.0)
        git_env = self._git_env(commit_ts=ts)
        target = repo_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.set_mtime_age(target, age_days)
        fakegit._run_git(("add", rel_path), cwd=repo_dir, env=git_env)
        fakegit._run_git(
            ("commit", "-m", message or f"add {rel_path}"),
            cwd=repo_dir,
            env=git_env,
        )
        return target

    def _make_ctx(
        self,
        *,
        roots: tuple[Path, ...],
        machine: MachineConfig | None = None,
        runner: Runner | None = None,
        deadline: float | None = None,
    ) -> ScanContext:
        loaded = load_default_rules()
        self.assertEqual(loaded.errors, ())
        active_runner = Runner(timeout=10.0, env=self.env) if runner is None else runner
        return ScanContext(
            roots=roots,
            rules=loaded.rules,
            machine=machine or MachineConfig(),
            runner=active_runner,
            inuse=InUseChecker(active_runner, home=self.home, roots=roots),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
            deadline=deadline,
        )

    def _invoke_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_check1_cold_git_repo_candidate_with_tier_and_activity_days(self) -> None:
        repo = self.work_dir / "cold-repo"
        self._init_git_repo(repo, gitignore="node_modules/\n", commit_age_days=20.0)
        self._commit_file(repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self.write_sized_file(
            repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.set_tree_age(repo, 20.0)

        ctx = self._make_ctx(roots=(self.work_dir,))
        items = scan_all(ctx, providers=[FsProvider()])
        by_path = {it.path: it for it in items}

        nm = by_path[str(repo / "node_modules")]
        self.assertEqual(nm.verdict, Verdict.CANDIDATE)
        self.assertEqual(nm.rule_id, "node-deps")
        self.assertEqual(nm.tier, "deps-build")
        self.assertIsNotNone(nm.activity_days)
        assert nm.activity_days is not None
        self.assertGreaterEqual(nm.activity_days, 19.9)
        self.assertLessEqual(nm.activity_days, 20.1)

    def test_check2_warm_and_cool_git_repo_matrix(self) -> None:
        # Warm repo: last commit 1d ago -> cache candidate, build/deps keep (active)
        warm_repo = self.work_dir / "warm-repo"
        self._init_git_repo(
            warm_repo,
            gitignore="node_modules/\ntarget/\n__pycache__/\n",
            commit_age_days=10.0,
        )
        self._commit_file(warm_repo, "package.json", '{"name":"proj-a"}\n', age_days=10.0)
        self._commit_file(warm_repo, "Cargo.toml", '[package]\nname="proj-a"\n', age_days=10.0)
        self._commit_file(warm_repo, "src/main.rs", "fn main() {}\n", age_days=1.0)
        self.write_sized_file(
            warm_repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.write_sized_file(
            warm_repo / "target" / "debug" / "app.rlib",
            4096,
            age_days=10.0,
        )
        self.write_sized_file(
            warm_repo / "pkg" / "__pycache__" / "mod.cpython-312.pyc",
            2048,
            age_days=10.0,
        )
        self.set_tree_age(warm_repo / "node_modules", 20.0)
        self.set_tree_age(warm_repo / "target", 10.0)
        self.set_tree_age(warm_repo / "pkg" / "__pycache__", 10.0)
        self.set_mtime_age(warm_repo / "src" / "main.rs", 1.0)
        self.set_mtime_age(warm_repo / "package.json", 10.0)
        self.set_mtime_age(warm_repo / "Cargo.toml", 10.0)
        self.set_mtime_age(warm_repo / ".gitignore", 10.0)

        items_warm = scan_all(self._make_ctx(roots=(warm_repo,)), providers=[FsProvider()])
        warm_by_path = {it.path: it for it in items_warm}

        warm_nm = warm_by_path[str(warm_repo / "node_modules")]
        self.assertEqual(warm_nm.verdict, Verdict.KEEP)
        self.assertTrue(warm_nm.reason.startswith("active ("), warm_nm.reason)
        self.assertEqual(warm_nm.tier, "deps-build")
        self.assertAlmostEqual(warm_nm.activity_days or 0.0, 1.0, delta=0.1)

        warm_target = warm_by_path[str(warm_repo / "target")]
        self.assertEqual(warm_target.verdict, Verdict.KEEP)
        self.assertTrue(warm_target.reason.startswith("active ("), warm_target.reason)
        self.assertEqual(warm_target.tier, "build-other-config")

        warm_pycache = warm_by_path[str(warm_repo / "pkg" / "__pycache__")]
        self.assertEqual(warm_pycache.verdict, Verdict.CANDIDATE)
        self.assertEqual(warm_pycache.tier, "cache")
        self.assertAlmostEqual(warm_pycache.activity_days or 0.0, 1.0, delta=0.1)

        # Cool repo: last commit 5d ago -> cache + build-other-config candidate, deps-build keep
        cool_repo = self.work_dir / "cool-repo"
        self._init_git_repo(
            cool_repo,
            gitignore="node_modules/\ntarget/\n__pycache__/\n",
            commit_age_days=20.0,
        )
        self._commit_file(cool_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self._commit_file(cool_repo, "Cargo.toml", '[package]\nname="proj-a"\n', age_days=20.0)
        self._commit_file(cool_repo, "src/lib.rs", "pub fn x() {}\n", age_days=5.0)
        self.write_sized_file(
            cool_repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.write_sized_file(
            cool_repo / "target" / "debug" / "app.rlib",
            4096,
            age_days=10.0,
        )
        self.write_sized_file(
            cool_repo / "pkg" / "__pycache__" / "mod.cpython-312.pyc",
            2048,
            age_days=10.0,
        )
        # Also a 2d-old __pycache__ to prove rule min_age_days still applies in a cool/cold repo
        self.write_sized_file(
            cool_repo / "fresh_pkg" / "__pycache__" / "m.pyc",
            1024,
            age_days=2.0,
        )
        self.set_tree_age(cool_repo / "node_modules", 20.0)
        self.set_tree_age(cool_repo / "target", 10.0)
        self.set_tree_age(cool_repo / "pkg" / "__pycache__", 10.0)
        self.set_tree_age(cool_repo / "fresh_pkg" / "__pycache__", 2.0)
        self.set_mtime_age(cool_repo / "src" / "lib.rs", 5.0)
        self.set_mtime_age(cool_repo / "package.json", 20.0)
        self.set_mtime_age(cool_repo / "Cargo.toml", 20.0)
        self.set_mtime_age(cool_repo / ".gitignore", 20.0)

        items_cool = scan_all(self._make_ctx(roots=(cool_repo,)), providers=[FsProvider()])
        cool_by_path = {it.path: it for it in items_cool}

        self.assertEqual(cool_by_path[str(cool_repo / "target")].verdict, Verdict.CANDIDATE)
        self.assertEqual(cool_by_path[str(cool_repo / "pkg" / "__pycache__")].verdict, Verdict.CANDIDATE)
        cool_nm = cool_by_path[str(cool_repo / "node_modules")]
        self.assertEqual(cool_nm.verdict, Verdict.KEEP)
        self.assertTrue(cool_nm.reason.startswith("active ("), cool_nm.reason)

        fresh_pyc = cool_by_path[str(cool_repo / "fresh_pkg" / "__pycache__")]
        self.assertEqual(fresh_pyc.verdict, Verdict.KEEP)
        self.assertTrue(fresh_pyc.reason.startswith("recent ("), fresh_pyc.reason)

    def test_check3_hot_file_modification_keeps_all_and_prunes_artifact_dirs(self) -> None:
        hot_repo = self.work_dir / "hot-repo"
        self._init_git_repo(
            hot_repo,
            gitignore="node_modules/\ntarget/\n__pycache__/\n",
            commit_age_days=20.0,
        )
        self._commit_file(hot_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self._commit_file(hot_repo, "Cargo.toml", '[package]\nname="proj-a"\n', age_days=20.0)
        self.write_sized_file(
            hot_repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.write_sized_file(hot_repo / "target" / "debug" / "a.rlib", 4096, age_days=20.0)
        self.write_sized_file(hot_repo / "__pycache__" / "a.pyc", 1024, age_days=20.0)
        self.set_tree_age(hot_repo, 20.0)

        # Modify a non-artifact file 1 hour ago -> every item is kept as hot
        self.write_sized_file(hot_repo / "src" / "edit.ts", 64, age_days=1.0 / 24.0)

        items_hot = scan_all(self._make_ctx(roots=(hot_repo,)), providers=[FsProvider()])
        by_path_hot = {it.path: it for it in items_hot}
        for art in (
            hot_repo / "node_modules",
            hot_repo / "target",
            hot_repo / "__pycache__",
        ):
            item = by_path_hot[str(art)]
            self.assertEqual(item.verdict, Verdict.KEEP, art)
            self.assertIn("hot", item.reason, art)
            self.assertLess((item.activity_days or 1.0) * 24.0, 1.5)

        # Fresh file inside a pruned artifact dir (dist/) must NOT make sibling __pycache__ hot
        pruned_repo = self.work_dir / "pruned-repo"
        self._init_git_repo(
            pruned_repo,
            gitignore="dist/\n__pycache__/\n",
            commit_age_days=20.0,
        )
        self._commit_file(pruned_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self.write_sized_file(pruned_repo / "__pycache__" / "a.pyc", 1024, age_days=20.0)
        self.set_tree_age(pruned_repo, 20.0)
        self.write_sized_file(
            pruned_repo / "dist" / "fresh.js", 512, age_days=1.0 / 24.0
        )
        self.set_tree_age(pruned_repo / "dist", 1.0 / 24.0)

        items_pruned = scan_all(self._make_ctx(roots=(pruned_repo,)), providers=[FsProvider()])
        by_path_pruned = {it.path: it for it in items_pruned}
        pyc = by_path_pruned[str(pruned_repo / "__pycache__")]
        self.assertEqual(pyc.verdict, Verdict.CANDIDATE)
        self.assertGreater(pyc.activity_days or 0.0, 19.0)

    def test_check4_git_ignored_proof_unignored_tracked_and_error(self) -> None:
        # 4a. Unignored node_modules -> keep "not git-ignored"
        unignored_repo = self.work_dir / "unignored-repo"
        self._init_git_repo(unignored_repo, gitignore="*.log\n", commit_age_days=20.0)
        self._commit_file(unignored_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self.write_sized_file(
            unignored_repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.set_tree_age(unignored_repo, 20.0)

        items_unignored = scan_all(
            self._make_ctx(roots=(unignored_repo,)), providers=[FsProvider()]
        )
        nm_unignored = next(
            it for it in items_unignored if it.path == str(unignored_repo / "node_modules")
        )
        self.assertEqual(nm_unignored.verdict, Verdict.KEEP)
        self.assertEqual(nm_unignored.reason, "not git-ignored")

        # 4b. Tracked folder (even force-added despite .gitignore) -> keep "not git-ignored"
        tracked_repo = self.work_dir / "tracked-repo"
        self._init_git_repo(tracked_repo, gitignore="node_modules/\n", commit_age_days=20.0)
        self._commit_file(tracked_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        nm_file = self.write_sized_file(
            tracked_repo / "node_modules" / "pkg" / "vendored.bin",
            60 * MiB,
            age_days=20.0,
        )
        git_env = self._git_env(commit_ts=self.now - (20.0 * 86400.0))
        fakegit._run_git(("add", "-f", str(nm_file)), cwd=tracked_repo, env=git_env)
        fakegit._run_git(("commit", "-m", "track vendored node_modules"), cwd=tracked_repo, env=git_env)
        self.set_tree_age(tracked_repo, 20.0)

        items_tracked = scan_all(
            self._make_ctx(roots=(tracked_repo,)), providers=[FsProvider()]
        )
        nm_tracked = next(
            it for it in items_tracked if it.path == str(tracked_repo / "node_modules")
        )
        self.assertEqual(nm_tracked.verdict, Verdict.KEEP)
        self.assertEqual(nm_tracked.reason, "not git-ignored")

        # 4c. check-ignore error -> fail-closed unsure
        class FailingCheckIgnoreRunner(Runner):
            def run(self, argv, *, timeout=None, cwd=None):
                if len(argv) >= 4 and argv[0] == "git" and "check-ignore" in argv:
                    return RunResult(
                        argv=tuple(argv),
                        returncode=128,
                        stdout="",
                        stderr="fatal: error",
                        ok=False,
                        unsure=True,
                        reason="git exited with status 128",
                    )
                return super().run(argv, timeout=timeout, cwd=cwd)

        err_repo = self.work_dir / "err-check-ignore"
        self._init_git_repo(err_repo, gitignore="node_modules/\n", commit_age_days=20.0)
        self._commit_file(err_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self.write_sized_file(
            err_repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.set_tree_age(err_repo, 20.0)

        items_err = scan_all(
            self._make_ctx(
                roots=(err_repo,),
                runner=FailingCheckIgnoreRunner(timeout=10.0, env=self.env),
            ),
            providers=[FsProvider()],
        )
        nm_err = next(it for it in items_err if it.path == str(err_repo / "node_modules"))
        self.assertEqual(nm_err.verdict, Verdict.KEEP)
        self.assertTrue(nm_err.reason.startswith("unsure: "), nm_err.reason)

    def test_check5_non_git_directory_activity_matrix_and_vacuous_git_ignore(self) -> None:
        def make_plain_dir(name: str, note_age_days: float) -> Path:
            proj = self.work_dir / f"plain-{name}"
            self.write_sized_file(proj / "package.json", 32, age_days=20.0)
            self.write_sized_file(proj / "Cargo.toml", 32, age_days=20.0)
            self.write_sized_file(
                proj / "node_modules" / "pkg" / "bundle.bin",
                60 * MiB,
                age_days=20.0,
            )
            self.write_sized_file(proj / "target" / "debug" / "a.rlib", 4096, age_days=10.0)
            self.write_sized_file(proj / "__pycache__" / "a.pyc", 1024, age_days=10.0)
            self.set_tree_age(proj, 20.0)
            self.set_tree_age(proj / "target", 10.0)
            self.set_tree_age(proj / "__pycache__", 10.0)
            self.write_sized_file(proj / "notes.txt", 32, age_days=note_age_days)
            return proj

        cold_dir = make_plain_dir("cold", 20.0)
        cool_dir = make_plain_dir("cool", 5.0)
        warm_dir = make_plain_dir("warm", 1.0)
        hot_dir = make_plain_dir("hot", 1.0 / 24.0)

        items = scan_all(
            self._make_ctx(roots=(cold_dir, cool_dir, warm_dir, hot_dir)),
            providers=[FsProvider()],
        )
        by_path = {it.path: it for it in items}

        # Cold: all candidate (git_ignored is vacuous outside git repos)
        for art in ("node_modules", "target", "__pycache__"):
            self.assertEqual(by_path[str(cold_dir / art)].verdict, Verdict.CANDIDATE, art)

        # Cool (5d): cache + build-other-config candidate; deps-build keep
        self.assertEqual(by_path[str(cool_dir / "__pycache__")].verdict, Verdict.CANDIDATE)
        self.assertEqual(by_path[str(cool_dir / "target")].verdict, Verdict.CANDIDATE)
        self.assertEqual(by_path[str(cool_dir / "node_modules")].verdict, Verdict.KEEP)
        self.assertTrue(by_path[str(cool_dir / "node_modules")].reason.startswith("active ("))

        # Warm (1d): cache candidate; build-other-config + deps-build keep
        self.assertEqual(by_path[str(warm_dir / "__pycache__")].verdict, Verdict.CANDIDATE)
        self.assertEqual(by_path[str(warm_dir / "target")].verdict, Verdict.KEEP)
        self.assertTrue(by_path[str(warm_dir / "target")].reason.startswith("active ("))
        self.assertEqual(by_path[str(warm_dir / "node_modules")].verdict, Verdict.KEEP)
        self.assertTrue(by_path[str(warm_dir / "node_modules")].reason.startswith("active ("))

        # Hot (1h): all keep (hot)
        for art in ("node_modules", "target", "__pycache__"):
            it = by_path[str(hot_dir / art)]
            self.assertEqual(it.verdict, Verdict.KEEP, art)
            self.assertIn("hot", it.reason, art)

    def test_check6_walk_cap_deadline_git_log_error_and_per_scan_cache(self) -> None:
        # 6a. Walk cap exceeded -> keep "unsure: activity unknown"
        cap_repo = self.work_dir / "cap-repo"
        self._init_git_repo(cap_repo, gitignore="node_modules/\n", commit_age_days=20.0)
        self._commit_file(cap_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        for idx in range(15):
            self.write_sized_file(cap_repo / "src" / f"f{idx}.txt", 16, age_days=20.0)
        self.write_sized_file(
            cap_repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.set_tree_age(cap_repo, 20.0)

        with mock.patch.object(activity, "MAX_ACTIVITY_WALK_ENTRIES", 10):
            items_cap = scan_all(
                self._make_ctx(roots=(cap_repo,)),
                providers=[FsProvider()],
            )
        nm_cap = next(it for it in items_cap if it.path == str(cap_repo / "node_modules"))
        self.assertEqual(nm_cap.verdict, Verdict.KEEP)
        self.assertEqual(nm_cap.reason, "unsure: activity unknown")
        self.assertIsNone(nm_cap.activity_days)

        # 6b. Expired deadline -> keep "unsure: activity unknown"
        items_deadline = scan_all(
            self._make_ctx(roots=(cap_repo,), deadline=time.monotonic() - 1.0),
            providers=[FsProvider()],
        )
        # Note: when deadline is already expired at root level, FsProvider skips walking root.
        # Verify repo_activity and evaluate_fs_candidate directly when deadline expires right before activity check.
        self.assertEqual(items_deadline, [])
        act_expired = activity.repo_activity(
            cap_repo / "node_modules",
            self._make_ctx(roots=(cap_repo,), deadline=time.monotonic() - 1.0),
        )
        self.assertIsNone(act_expired.days)

        # 6c. Failing git log -> keep "unsure: activity unknown"
        class FailingGitLogRunner(Runner):
            def run(self, argv, *, timeout=None, cwd=None):
                if len(argv) >= 4 and argv[0] == "git" and "log" in argv:
                    return RunResult(
                        argv=tuple(argv),
                        returncode=128,
                        stdout="",
                        stderr="fatal: bad object HEAD",
                        ok=False,
                        unsure=True,
                        reason="git exited with status 128",
                    )
                return super().run(argv, timeout=timeout, cwd=cwd)

        items_log_err = scan_all(
            self._make_ctx(
                roots=(cap_repo,),
                runner=FailingGitLogRunner(timeout=10.0, env=self.env),
            ),
            providers=[FsProvider()],
        )
        nm_log_err = next(
            it for it in items_log_err if it.path == str(cap_repo / "node_modules")
        )
        self.assertEqual(nm_log_err.verdict, Verdict.KEEP)
        self.assertEqual(nm_log_err.reason, "unsure: activity unknown")

        # 6d. Per-scan cache: repo with 3 tiered artifacts calls `git log` only once
        cache_repo = self.work_dir / "cache-repo"
        self._init_git_repo(
            cache_repo,
            gitignore="node_modules/\ntarget/\n__pycache__/\n",
            commit_age_days=20.0,
        )
        self._commit_file(cache_repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self._commit_file(cache_repo, "Cargo.toml", '[package]\nname="proj-a"\n', age_days=20.0)
        self.write_sized_file(
            cache_repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.write_sized_file(cache_repo / "target" / "debug" / "a.rlib", 4096, age_days=20.0)
        self.write_sized_file(cache_repo / "__pycache__" / "a.pyc", 1024, age_days=20.0)
        self.set_tree_age(cache_repo, 20.0)

        counting = helpers.CountingRunner(timeout=10.0, env=self.env)
        items_cached = scan_all(
            self._make_ctx(roots=(cache_repo,), runner=counting),
            providers=[FsProvider()],
        )
        self.assertEqual(len(items_cached), 3)
        git_log_calls = [
            argv for argv in counting.calls if argv and argv[0] == "git" and "log" in argv
        ]
        self.assertEqual(len(git_log_calls), 1, git_log_calls)

    def test_check7_untiered_rule_unchanged(self) -> None:
        uv_cache = self.home / ".cache" / "uv"
        self.write_sized_file(uv_cache / "wheels.bin", 55 * MiB, age_days=14.0)
        self.set_tree_age(uv_cache, 14.0)

        items = scan_all(self._make_ctx(roots=(self.home,)), providers=[FsProvider()])
        uv_item = next(it for it in items if it.path == str(uv_cache))
        self.assertEqual(uv_item.rule_id, "uv-cache")
        self.assertEqual(uv_item.verdict, Verdict.CANDIDATE)
        self.assertEqual(uv_item.action, ActionSpec(ActionKind.COMMAND, ("uv", "cache", "prune")))
        self.assertIsNone(uv_item.tier)
        self.assertIsNone(uv_item.activity_days)

    def test_check8_json_schema_history_compat_and_readonly(self) -> None:
        repo = self.work_dir / "cli-repo"
        self._init_git_repo(repo, gitignore="node_modules/\n", commit_age_days=20.0)
        self._commit_file(repo, "package.json", '{"name":"proj-a"}\n', age_days=20.0)
        self.write_sized_file(
            repo / "node_modules" / "pkg" / "bundle.bin",
            60 * MiB,
            age_days=20.0,
        )
        self.set_tree_age(repo, 20.0)

        uv_cache = self.home / ".cache" / "uv"
        self.write_sized_file(uv_cache / "wheels.bin", 55 * MiB, age_days=14.0)
        self.set_tree_age(uv_cache, 14.0)

        before_repo = helpers.snapshot_tree(repo)
        index_before = os.lstat(repo / ".git" / "index").st_mtime_ns

        rc_scan, out_scan, err_scan = self._invoke_cli(
            [
                "scan",
                "--root",
                str(repo),
                "--root",
                str(self.home),
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--save",
                "--json",
            ]
        )
        self.assertEqual(rc_scan, 0, err_scan)
        self.assertEqual(err_scan, "")

        self.assertEqual(before_repo, helpers.snapshot_tree(repo))
        self.assertEqual(os.lstat(repo / ".git" / "index").st_mtime_ns, index_before)

        payload = json.loads(out_scan)
        self.assertEqual(payload["schema_version"], 1)
        by_path = {it["path"]: it for it in payload["items"]}

        nm_json = by_path[str(repo / "node_modules")]
        self.assertEqual(nm_json["verdict"], "candidate")
        self.assertEqual(nm_json["tier"], "deps-build")
        self.assertIsInstance(nm_json["activity_days"], (int, float))
        self.assertGreaterEqual(nm_json["activity_days"], 19.9)

        uv_json = by_path[str(uv_cache)]
        self.assertEqual(uv_json["verdict"], "candidate")
        self.assertIsNone(uv_json["tier"])
        self.assertIsNone(uv_json["activity_days"])

        # Seed an old snapshot (pre-activity-tiers, no tier/activity_days keys) and run history
        saved_date = date.fromisoformat(payload["generated_at"][:10])
        prev_day = saved_date - timedelta(days=1)
        scans_dir = self.state_dir / "scans"
        old_snap = scans_dir / f"scan-{prev_day.strftime('%Y%m%d')}T030000Z.json"
        old_payload = {
            "schema_version": 1,
            "generated_at": f"{prev_day.isoformat()}T03:00:00Z",
            "roots": [str(repo)],
            "warnings": [],
            "summary": {
                "total_items": 1,
                "total_bytes": 10 * MiB,
                "candidate_items": 1,
                "candidate_bytes": 10 * MiB,
                "keep_items": 0,
                "keep_bytes": 0,
                "unsure_items": 0,
            },
            "totals_by_category": {
                "deps/build": {
                    "count": 1,
                    "bytes": 10 * MiB,
                    "candidate_count": 1,
                    "candidate_bytes": 10 * MiB,
                    "keep_count": 0,
                    "keep_bytes": 0,
                }
            },
            "totals_by_class": {},
            "items": [
                {
                    "id": "legacy0001",
                    "provider": "fs",
                    "kind": "deps",
                    "category": "deps/build",
                    "path": str(repo / "node_modules"),
                    "size_bytes": 10 * MiB,
                    "age_days": 10.0,
                    "owner": None,
                    "cls": "regenerable",
                    "verdict": "candidate",
                    "verdict_label": "candidate (stale and unused)",
                    "reason": "stale and unused",
                    "rule_id": "node-deps",
                    "action": {"kind": "rmtree", "argv": []},
                    "undo": "npm ci",
                }
            ],
        }
        old_snap.write_text(json.dumps(old_payload, indent=2) + "\n", encoding="utf-8")

        fake_trash = self.work_dir / "FakeTrash"
        fake_trash.mkdir()
        rc_hist, out_hist, err_hist = self._invoke_cli(
            [
                "history",
                "--days",
                "2",
                "--end-date",
                saved_date.isoformat(),
                "--state-dir",
                str(self.state_dir),
                "--trash-dir",
                str(fake_trash),
                "--home",
                str(self.home),
                "--json",
            ]
        )
        self.assertEqual(rc_hist, 0, err_hist)
        self.assertEqual(err_hist, "")
        hist = json.loads(out_hist)
        self.assertEqual(hist["warnings"], [])
        self.assertEqual(len(hist["rows"]), 2)
        self.assertTrue(all(r["measured"] for r in hist["rows"]))

    def test_git_ignored_finds_repo_root_above_scan_root(self) -> None:
        repo = self.work_dir / "subroot-repo"
        self._init_git_repo(
            repo,
            gitignore="packages/ignored-app/dist/\n",
            commit_age_days=20.0,
        )

        tracked_app = repo / "packages" / "tracked-app"
        self._commit_file(
            repo,
            "packages/tracked-app/package.json",
            '{"name":"proj-a"}\n',
            age_days=20.0,
        )
        self.write_sized_file(
            tracked_app / "dist" / "bundle.bin",
            11 * MiB,
            age_days=20.0,
        )
        git_env = self._git_env(commit_ts=self.now - (20.0 * 86400.0))
        fakegit._run_git(
            ("add", "packages/tracked-app/dist/bundle.bin"),
            cwd=repo,
            env=git_env,
        )
        fakegit._run_git(("commit", "-m", "track dist"), cwd=repo, env=git_env)

        ignored_app = repo / "packages" / "ignored-app"
        self._commit_file(
            repo,
            "packages/ignored-app/package.json",
            '{"name":"proj-b"}\n',
            age_days=20.0,
        )
        self.write_sized_file(
            ignored_app / "dist" / "bundle.bin",
            11 * MiB,
            age_days=20.0,
        )

        self.set_tree_age(repo, 20.0)

        scan_root = repo / "packages"
        ctx = self._make_ctx(roots=(scan_root,))
        items = scan_all(ctx, providers=[FsProvider()])
        by_path = {it.path: it for it in items}

        tracked_item = by_path[str(tracked_app / "dist")]
        self.assertEqual(tracked_item.rule_id, "project-build-dist")
        self.assertEqual(tracked_item.verdict, Verdict.KEEP)
        self.assertEqual(tracked_item.reason, "not git-ignored")

        ignored_item = by_path[str(ignored_app / "dist")]
        self.assertEqual(ignored_item.rule_id, "project-build-dist")
        self.assertEqual(ignored_item.verdict, Verdict.CANDIDATE)

        self.assertIsNone(activity.find_repo_root(tracked_app / "dist", (scan_root,)))
        self.assertEqual(
            activity.resolve_activity_unit(tracked_app / "dist", (scan_root,)),
            (tracked_app, False),
        )
        self.assertEqual(activity.find_repo_root(tracked_app / "dist", None), repo)
        self.assertEqual(
            activity.check_git_ignored(tracked_app / "dist", ctx),
            activity.GitIgnoreResult(ignored=False, unsure_reason=None),
        )
        self.assertEqual(
            activity.check_git_ignored(ignored_app / "dist", ctx),
            activity.GitIgnoreResult(ignored=True, unsure_reason=None),
        )


if __name__ == "__main__":
    unittest.main()
