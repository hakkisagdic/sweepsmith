"""Tests for process cwd and command-line in-use detection (`inuse.py`) and P11."""

from __future__ import annotations

import os
import signal
import sys
import unittest
from pathlib import Path

try:
    import fakeproc
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakeproc, helpers

from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ScanContext, Verdict
from sweepsmith.providers.fs import FsProvider
from sweepsmith.rules import load_default_rules
from sweepsmith.run import Runner


class TestInUseProcessSources(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.fake = fakeproc.FakeProcs(self.tmp)

    def test_cwd_and_command_line_match_exact_ancestors_and_descendants(self) -> None:
        cwd_proj = self.work_dir / "team" / "proj-a" / "sub"
        cmd_proj = self.work_dir / "team" / "proj-b"
        other_proj = self.work_dir / "team" / "proj-c"
        for folder in (cwd_proj, cmd_proj, other_proj):
            folder.mkdir(parents=True)

        self.fake.set_ps(
            [
                fakeproc.ps_row(1, 0, "/sbin/launchd"),
                fakeproc.ps_row(30101, 1, "python3 worker.py"),
                fakeproc.ps_row(
                    30102,
                    1,
                    f"python3 runner.py --workdir={cmd_proj} {self.work_dir / 'team' / 'script.py'}",
                ),
                fakeproc.ps_row(os.getpid(), 1, f"python3 -m sweepsmith scan --root {other_proj}"),
            ]
        )
        self.fake.set_lsof(
            {
                1: "/",
                30101: str(cwd_proj),
                30102: "/tmp",
                os.getpid(): str(other_proj),
            },
            {},
        )

        calls: list[tuple[str, ...]] = []
        base_runner = self.fake.runner()

        class RecordingRunner(Runner):
            def run(self, argv, *, timeout=None, cwd=None):
                calls.append(tuple(argv))
                return base_runner.run(argv, timeout=timeout, cwd=cwd)

        checker = InUseChecker(
            RecordingRunner(timeout=20.0, env=base_runner.env),
            home=self.home,
            roots=(self.work_dir,),
        )

        # Exact cwd match, ancestor of cwd, and descendant of cwd
        exact_cwd = checker.check(cwd_proj)
        self.assertTrue(exact_cwd.in_use)
        self.assertEqual(exact_cwd.reason, "used by running process 30101 (cwd)")

        anc_cwd = checker.check(self.work_dir / "team" / "proj-a")
        self.assertTrue(anc_cwd.in_use)
        self.assertEqual(anc_cwd.reason, "used by running process 30101 (cwd)")

        desc_cwd = checker.check(cwd_proj / "target" / "debug")
        self.assertTrue(desc_cwd.in_use)
        self.assertEqual(desc_cwd.reason, "used by running process 30101 (cwd)")

        # Exact command-line arg, ancestor of arg, and descendant of arg
        exact_cmd = checker.check(cmd_proj)
        self.assertTrue(exact_cmd.in_use)
        self.assertEqual(exact_cmd.reason, "used by running process 30102 (command line)")

        desc_cmd = checker.check(cmd_proj / "node_modules")
        self.assertTrue(desc_cmd.in_use)
        self.assertEqual(desc_cmd.reason, "used by running process 30102 (command line)")

        anc_script = checker.check(self.work_dir / "team")
        self.assertTrue(anc_script.in_use)
        self.assertIn("3010", anc_script.reason)

        # Unrelated sibling (and tool's own pid / root `/`) is NOT in use
        unrelated = checker.check(other_proj)
        self.assertFalse(unrelated.in_use)
        self.assertFalse(unrelated.unsure)

        # Cached single pass: only 3 read-only commands executed across all checks, never -E
        self.assertEqual(len(calls), 3)
        for argv in calls:
            self.assertNotIn("-E", argv)
            self.assertNotIn("e", argv)

    def test_ps_or_cwd_lsof_failure_returns_unsure_keep(self) -> None:
        target = self.work_dir / "acme-stale"
        target.mkdir(parents=True)

        (self.fake.bin / "ps").write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
        s_ps = InUseChecker(self.fake.runner()).check(target)
        self.assertFalse(s_ps.in_use)
        self.assertTrue(s_ps.unsure)
        self.assertIn("ps", s_ps.reason)

        # Restore ps, break lsof -d cwd only
        fake2 = fakeproc.FakeProcs(self.tmp / "second")
        (fake2.bin / "lsof").write_text(
            f"#!{sys.executable}\nimport sys\nsys.exit(2 if '-d' in sys.argv else 0)\n",
            encoding="utf-8",
        )
        s_cwd = InUseChecker(fake2.runner()).check(target)
        self.assertFalse(s_cwd.in_use)
        self.assertTrue(s_cwd.unsure)
        self.assertIn("lsof", s_cwd.reason)

    def test_p11_fs_provider_keeps_temp_folders_used_by_cwd_or_command_until_process_ends(self) -> None:
        scan_root = self.work_dir / "p11-root"
        temp_cwd = scan_root / "acme-cwd-hold"
        temp_cmd = scan_root / "acme-cmd-hold"
        temp_idle = scan_root / "acme-idle-free"
        neutral_dir = self.work_dir / "neutral-cwd"
        neutral_dir.mkdir(parents=True)

        for folder in (temp_cwd, temp_cmd, temp_idle):
            self.write_sized_file(folder / "payload.bin", 4096, age_days=3.0)
            self.set_tree_age(folder, 3.0)

        pid_cwd = fakeproc.start_detached(
            [sys.executable, "-c", "import time; time.sleep(120)"],
            temp_cwd,
        )
        self.addCleanup(fakeproc.stop_own, pid_cwd)

        cmd_target_arg = str(temp_cmd / "payload.bin")
        pid_cmd = fakeproc.start_detached(
            [sys.executable, "-c", "import time; time.sleep(120)", cmd_target_arg],
            neutral_dir,
        )
        self.addCleanup(fakeproc.stop_own, pid_cmd)

        self.fake.mark_real([pid_cwd, pid_cmd])
        self.fake.set_ps(
            [
                fakeproc.ps_row(pid_cwd, 1, f"{sys.executable} -c sleep"),
                fakeproc.ps_row(pid_cmd, 1, f"{sys.executable} -c sleep {cmd_target_arg}"),
            ]
        )
        self.fake.set_lsof(
            {pid_cwd: str(temp_cwd), pid_cmd: str(neutral_dir)},
            {},
        )

        rules = load_default_rules().rules
        machine = MachineConfig(temp_prefixes={"acme-*": "worker-p11"})

        def run_fs_scan() -> dict[str, object]:
            runner = self.fake.runner()
            ctx = ScanContext(
                roots=(scan_root,),
                rules=rules,
                machine=machine,
                runner=runner,
                inuse=InUseChecker(runner, home=self.home, roots=(scan_root,)),
                now=self.now,
                home=self.home,
                state_dir=self.state_dir,
                env=runner.env or {},
            )
            items = scan_all(ctx, providers=[FsProvider()])
            return {it.path: it for it in items}

        while_running = run_fs_scan()
        it_cwd = while_running[str(temp_cwd)]
        it_cmd = while_running[str(temp_cmd)]
        it_idle = while_running[str(temp_idle)]

        self.assertEqual(it_cwd.verdict, Verdict.KEEP)  # type: ignore[attr-defined]
        self.assertIn(str(pid_cwd), it_cwd.reason)  # type: ignore[attr-defined]
        self.assertIn("cwd", it_cwd.reason)  # type: ignore[attr-defined]

        self.assertEqual(it_cmd.verdict, Verdict.KEEP)  # type: ignore[attr-defined]
        self.assertIn(str(pid_cmd), it_cmd.reason)  # type: ignore[attr-defined]
        self.assertIn("command line", it_cmd.reason)  # type: ignore[attr-defined]

        self.assertEqual(it_idle.verdict, Verdict.CANDIDATE)  # type: ignore[attr-defined]

        # Stop only the exact test-started pids and wait for them to exit
        os.kill(pid_cwd, signal.SIGTERM)
        os.kill(pid_cmd, signal.SIGTERM)
        self.assertTrue(fakeproc.wait_dead(pid_cwd))
        self.assertTrue(fakeproc.wait_dead(pid_cmd))

        after_exit = run_fs_scan()
        self.assertEqual(after_exit[str(temp_cwd)].verdict, Verdict.CANDIDATE)  # type: ignore[attr-defined]
        self.assertEqual(after_exit[str(temp_cmd)].verdict, Verdict.CANDIDATE)  # type: ignore[attr-defined]
        self.assertEqual(after_exit[str(temp_idle)].verdict, Verdict.CANDIDATE)  # type: ignore[attr-defined]

    @unittest.skipUnless(fakeproc.real_tools_work(), "real ps/lsof are blocked in this environment")
    def test_p11_real_runner_fs_provider_end_to_end(self) -> None:
        scan_root = Path(os.path.realpath(self.work_dir / "p11-real"))
        temp_cwd = scan_root / "acme-real-cwd"
        temp_cmd = scan_root / "acme-real-cmd"
        neutral = Path(os.path.realpath(self.work_dir / "p11-neutral"))
        neutral.mkdir(parents=True)

        for folder in (temp_cwd, temp_cmd):
            self.write_sized_file(folder / "data.txt", 4096, age_days=3.0)
            self.set_tree_age(folder, 3.0)

        pid_cwd = fakeproc.start_detached(
            [sys.executable, "-c", "import time; time.sleep(120)"],
            temp_cwd,
        )
        self.addCleanup(fakeproc.stop_own, pid_cwd)

        pid_cmd = fakeproc.start_detached(
            [sys.executable, "-c", "import time; time.sleep(120)", str(temp_cmd / "data.txt")],
            neutral,
        )
        self.addCleanup(fakeproc.stop_own, pid_cmd)

        rules = load_default_rules().rules
        machine = MachineConfig(temp_prefixes={"acme-*": "worker-real"})

        def scan_real():
            runner = Runner(timeout=30.0)
            ctx = ScanContext(
                roots=(scan_root,),
                rules=rules,
                machine=machine,
                runner=runner,
                inuse=InUseChecker(runner, home=self.home, roots=(scan_root,)),
                now=self.now,
                home=self.home,
                state_dir=self.state_dir,
                env=dict(os.environ),
            )
            return {it.path: it for it in scan_all(ctx, providers=[FsProvider()])}

        during = scan_real()
        self.assertEqual(during[str(temp_cwd)].verdict, Verdict.KEEP)
        self.assertIn(str(pid_cwd), during[str(temp_cwd)].reason)
        self.assertEqual(during[str(temp_cmd)].verdict, Verdict.KEEP)
        self.assertIn(str(pid_cmd), during[str(temp_cmd)].reason)

        os.kill(pid_cwd, signal.SIGTERM)
        os.kill(pid_cmd, signal.SIGTERM)
        self.assertTrue(fakeproc.wait_dead(pid_cwd))
        self.assertTrue(fakeproc.wait_dead(pid_cmd))

        after = scan_real()
        self.assertEqual(after[str(temp_cwd)].verdict, Verdict.CANDIDATE)
        self.assertEqual(after[str(temp_cmd)].verdict, Verdict.CANDIDATE)


if __name__ == "__main__":
    unittest.main()
