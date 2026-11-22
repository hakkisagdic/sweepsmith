"""Concurrent providers, bounded git pool, models walk pruning, fs mount/.git guards."""

from __future__ import annotations

import os
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import fakegit
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakegit, helpers

from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ScanContext
from sweepsmith.providers import models as models_mod
from sweepsmith.providers.fs import FsProvider
from sweepsmith.providers.git import GitProvider
from sweepsmith.providers.models import ModelsProvider
from sweepsmith.rules import load_default_rules
from sweepsmith.run import Runner, RunResult


class _SlowGitRunner(Runner):
    """Runner that records how many `git worktree list` calls overlap in time."""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self._lock = threading.Lock()
        self.inflight = 0
        self.max_inflight = 0

    def run(self, argv, *, timeout=None, cwd=None) -> RunResult:  # type: ignore[override]
        is_list = "worktree" in argv and "list" in argv
        if is_list:
            with self._lock:
                self.inflight += 1
                self.max_inflight = max(self.max_inflight, self.inflight)
            time.sleep(0.15)
        try:
            return super().run(argv, timeout=timeout, cwd=cwd)
        finally:
            if is_list:
                with self._lock:
                    self.inflight -= 1


class _Boom:
    name = "boom"

    def scan(self, ctx):
        raise RuntimeError("secret detail that must not reach the report")


class _Waiter:
    """Only completes when its peer runs at the same time."""

    def __init__(self, name: str, barrier: threading.Barrier) -> None:
        self.name = name
        self._barrier = barrier

    def scan(self, ctx):
        self._barrier.wait(timeout=10)
        ctx.warnings.append(f"hello from {self.name}")
        return []


def _records(items):
    return [it.to_dict() for it in items]


class ConcurrentProviderTests(helpers.SandboxTestCase):
    def _ctx(self, roots, runner=None, **kw) -> ScanContext:
        loaded = load_default_rules()
        self.assertEqual(loaded.errors, ())
        runner = runner or helpers.CountingRunner(timeout=30.0, env=self.env)
        return ScanContext(
            roots=tuple(roots),
            rules=loaded.rules,
            machine=MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner, home=self.home, roots=tuple(roots)),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
            **kw,
        )

    def _fixture(self) -> Path:
        root = self.work_dir / "fx"
        for i in range(4):
            proj = root / f"app-{i}"
            self.write_sized_file(proj / "package.json", 32, age_days=10)
            self.write_sized_file(proj / "node_modules" / "p" / "a.js", 256, age_days=10)
            self.set_tree_age(proj, 10)
        for i in range(3):
            fake = fakegit.create_fake_repo(
                self.tmp / "repos",
                f"repo-{i}",
                home=self.home,
                base_env=self.env,
                repo_parent=root,
            )
            wt = fake.add_worktree(self.tmp / f"wt-{i}", new_branch=f"feat-{i}")
            fake.commit_file("f.txt", "x\n", message="c", cwd=wt)
            fake.set_age_hours(wt, 48.0, now=self.now)
        return root

    def _providers(self):
        return [FsProvider(), GitProvider(), ModelsProvider()]

    def test_concurrent_equals_serial_with_stable_order(self) -> None:
        root = self._fixture()
        serial_ctx = self._ctx((root, self.tmp), serial=True)
        serial = scan_all(serial_ctx, providers=self._providers())
        conc_ctx = self._ctx((root, self.tmp))
        conc = scan_all(conc_ctx, providers=self._providers())

        self.assertTrue(serial)
        self.assertEqual(_records(conc), _records(serial))
        self.assertEqual(conc_ctx.warnings, serial_ctx.warnings)
        self.assertEqual(sorted(conc_ctx.timings), ["fs", "git", "models"])
        self.assertEqual(sorted(serial_ctx.timings), ["fs", "git", "models"])
        again = scan_all(self._ctx((root, self.tmp)), providers=self._providers())
        self.assertEqual(_records(again), _records(conc))

    def test_failing_provider_is_provider_error_and_others_return(self) -> None:
        root = self._fixture()
        for serial in (False, True):
            with self.subTest(serial=serial):
                ctx = self._ctx((root,), serial=serial)
                items = scan_all(ctx, providers=[FsProvider(), _Boom(), ModelsProvider()])
                self.assertIn("provider_error: boom: RuntimeError", ctx.warnings)
                self.assertFalse(any("secret detail" in w for w in ctx.warnings))
                self.assertTrue(any(it.provider == "fs" for it in items))
                self.assertEqual(sorted(ctx.timings), ["boom", "fs", "models"])

    def test_providers_really_overlap(self) -> None:
        barrier = threading.Barrier(2)
        ctx = self._ctx((self.work_dir,))
        scan_all(ctx, providers=[_Waiter("a", barrier), _Waiter("b", barrier)])
        self.assertEqual(ctx.warnings, ["hello from a", "hello from b"])

    def test_budget_exceeded_skips_non_fs_in_both_modes(self) -> None:
        root = self._fixture()
        for serial in (False, True):
            with self.subTest(serial=serial):
                ctx = self._ctx((root,), serial=serial, deadline=time.monotonic() - 1.0)
                scan_all(ctx, providers=self._providers())
                self.assertIn("budget exceeded; skipped provider: git", ctx.warnings)
                self.assertIn("budget exceeded; skipped provider: models", ctx.warnings)
                self.assertEqual(ctx.timings["git"], 0.0)
                self.assertIn("fs", ctx.timings)

    def test_git_pool_overlaps_and_matches_serial(self) -> None:
        root = self._fixture()
        slow = _SlowGitRunner(timeout=30.0, env=self.env)
        pooled_ctx = self._ctx((root, self.tmp), runner=slow)
        with mock.patch("os.cpu_count", return_value=8):
            pooled = list(GitProvider().scan(pooled_ctx))
        self.assertGreater(slow.max_inflight, 1)

        slow_serial = _SlowGitRunner(timeout=30.0, env=self.env)
        serial_ctx = self._ctx((root, self.tmp), runner=slow_serial, serial=True)
        serial = list(GitProvider().scan(serial_ctx))
        self.assertEqual(slow_serial.max_inflight, 1)
        self.assertEqual(_records(pooled), _records(serial))
        self.assertEqual(pooled_ctx.warnings, serial_ctx.warnings)

    def test_inuse_checker_loads_once_and_every_thread_sees_the_result(self) -> None:
        target = self.work_dir / "busy"
        target.mkdir()
        env = dict(self.env)
        env["FAKE_LSOF_OPEN_PATHS"] = str(target / "f.txt")
        env["FAKE_LSOF_SLEEP"] = "0.3"
        runner = helpers.CountingRunner(timeout=30.0, env=env)
        checker = InUseChecker(runner, home=self.home)
        results: list[bool] = []
        lock = threading.Lock()

        def work() -> None:
            st = checker.check(target)
            with lock:
                results.append(st.in_use)

        threads = [threading.Thread(target=work) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results, [True] * 6)
        self.assertEqual(runner.count_command("lsof"), 2)  # open files + cwd, once

    def test_models_loose_walk_prunes_dependency_trees(self) -> None:
        root = self.work_dir / "m"
        self.write_sized_file(root / "keep" / "weights.gguf", 2048)
        self.write_sized_file(root / "app" / "node_modules" / "x" / "w.gguf", 2048)
        self.write_sized_file(root / "app" / ".venv" / "lib" / "w.safetensors", 2048)
        with mock.patch.object(models_mod, "MIN_LOOSE_WEIGHT_BYTES", 1000):
            ctx = self._ctx((root,))
            items = scan_all(ctx, providers=[ModelsProvider()])
        paths = [it.path for it in items]
        self.assertEqual(paths, [str(root / "keep" / "weights.gguf")])

    def test_fs_never_descends_into_dot_git(self) -> None:
        root = self.work_dir / "g"
        proj = root / "app"
        self.write_sized_file(proj / "package.json", 32, age_days=10)
        self.write_sized_file(proj / ".git" / "sub" / "node_modules" / "x.js", 256, age_days=10)
        self.set_tree_age(proj, 10)
        ctx = self._ctx((root,))
        items = scan_all(ctx, providers=[FsProvider()])
        self.assertFalse(any(f"{os.sep}.git{os.sep}" in it.path for it in items))

    def test_fs_does_not_cross_a_device_change(self) -> None:
        root = self.work_dir / "d"
        proj = root / "group" / "app"
        self.write_sized_file(proj / "package.json", 32, age_days=10)
        self.write_sized_file(proj / "node_modules" / "x.js", 256, age_days=10)
        self.set_tree_age(proj, 10)

        normal = scan_all(self._ctx((root,)), providers=[FsProvider()])
        self.assertTrue(any(it.path.endswith("node_modules") for it in normal))

        # Pretend the root lives on another device than everything beneath it.
        with mock.patch("sweepsmith.providers.fs._device_of", return_value=-1):
            fenced = scan_all(self._ctx((root,)), providers=[FsProvider()])
        self.assertFalse(any(it.path.endswith("node_modules") for it in fenced))


if __name__ == "__main__":
    unittest.main()
