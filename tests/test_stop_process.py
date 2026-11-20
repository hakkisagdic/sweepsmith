"""Acceptance tests P6, P7, P10, P12 and P13 for `sweepsmith stop-process`."""

from __future__ import annotations

import argparse
import ast
import io
import itertools
import json
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import fakeproc
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakeproc, helpers

from sweepsmith.cli import build_parser
from sweepsmith.cli import main as cli_main
from sweepsmith.commands.stop_process import (
    latest_report_path,
    run_stop_process,
)
from sweepsmith.config import MachineConfig
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import Item, ScanContext
from sweepsmith.providers.processes import ProcessesProvider
from sweepsmith.report import build_report, format_json, format_text

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"

FAKE_TOKEN = "sk-prod-" + "0123456789abcdef"
FAKE_PASS = "s3cr3t" + "-value-99"
FORBIDDEN_PROC_BINS = ("p" + "kill", "kill" + "all", "p" + "grep")


def _wait_file(path: Path, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.05)
    return path.exists()


class StopProcessTestCase(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.fake = fakeproc.FakeProcs(self.tmp)
        self.jobs = self.state_dir / "jobs"
        self.jobs.mkdir(parents=True, exist_ok=True)
        self.scans_dir = self.state_dir / "scans"
        self.scans_dir.mkdir(parents=True, exist_ok=True)
        self.ledger_path = self.state_dir / "ledger.jsonl"

    def start_owned_detached(
        self, argv: list[str], cwd: Path, env: dict[str, str] | None = None
    ) -> int:
        pid = fakeproc.start_detached(argv, cwd, env)
        self.addCleanup(fakeproc.stop_own, pid)
        return pid

    def write_job(self, name: str, **fields: object) -> None:
        (self.jobs / f"{name}.json").write_text(json.dumps(fields), encoding="utf-8")

    def save_scan_snapshot(
        self,
        stamp: str,
        *,
        extra_items: list[Item] = (),
        roots: tuple[Path, ...] = (),
    ) -> Path:
        runner = self.fake.runner()
        provider = ProcessesProvider(
            sleep=lambda _s: None,
            clock=itertools.count(0.0, 3.0).__next__,
        )
        ctx = ScanContext(
            roots=roots or (self.work_dir,),
            rules=(),
            machine=MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner, home=self.home, roots=roots or (self.work_dir,)),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=runner.env or {},
        )
        items = [*provider.scan(ctx), *extra_items]
        report = build_report(items, roots=ctx.roots, warnings=ctx.warnings)
        snap = self.scans_dir / f"scan-{stamp}.json"
        snap.write_text(format_json(report), encoding="utf-8")
        return snap

    def read_ledger(self) -> list[dict[str, object]]:
        if not self.ledger_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.ledger_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def invoke_stop(
        self,
        pids: list[int],
        *,
        force_kill: list[int] | None = None,
        grace: float = 2.0,
        report: Path | None = None,
    ) -> tuple[int, str]:
        ns = argparse.Namespace(
            pid=pids,
            force_kill=force_kill,
            report=str(report) if report else None,
            grace=grace,
            state_dir=str(self.state_dir),
            home=str(self.home),
            ledger=str(self.ledger_path),
        )
        buf = io.StringIO()
        rc = run_stop_process(ns, runner=self.fake.runner(), out=buf)
        return rc, buf.getvalue()


class TestStopProcessRefusalsAndSafety(StopProcessTestCase):
    def test_p6_refuses_unlisted_pid_older_snapshot_and_non_candidate_items(self) -> None:
        cwd_old = self.work_dir / "old-cand"
        cwd_keep = self.work_dir / "unknown-keep"
        cwd_run = self.work_dir / "running-keep"
        for d in (cwd_old, cwd_keep, cwd_run):
            d.mkdir(parents=True)

        live_pid = self.start_owned_detached(
            [sys.executable, "-c", "import time; time.sleep(120)"], cwd_keep
        )
        old_cand_pid = self.start_owned_detached(
            [sys.executable, "-c", "import time; time.sleep(120)"], cwd_old
        )

        # Older snapshot where old_cand_pid WAS a candidate
        self.write_job("old", id="job-old", state="finished", pid=old_cand_pid)
        self.fake.mark_real([live_pid, old_cand_pid])
        self.fake.set_ps([fakeproc.ps_row(old_cand_pid, 1, "python3 old.py", elapsed=3600)])
        self.fake.set_lsof({old_cand_pid: str(cwd_old)}, {})
        self.save_scan_snapshot("20261120T080000Z")

        # Newer (latest) snapshot: old_cand_pid is absent; live_pid has unknown owner (keep);
        # 61099 is owned by running job (keep).
        (self.jobs / "old.json").unlink()
        self.write_job("run", id="job-live", state="running", pid=61099)
        self.fake.set_ps(
            [
                fakeproc.ps_row(live_pid, 1, "python3 keep.py", elapsed=3600),
                fakeproc.ps_row(61099, 1, "python3 active.py", elapsed=3600),
            ]
        )
        self.fake.set_lsof({live_pid: str(cwd_keep), 61099: str(cwd_run)}, {})
        newest = self.save_scan_snapshot("20261120T090000Z")
        self.assertEqual(latest_report_path(self.state_dir), newest)

        rc, out = self.invoke_stop([old_cand_pid, live_pid, 61099, 999991])
        self.assertEqual(rc, 1)
        self.assertIn(f"pid {old_cand_pid}: refused: pid {old_cand_pid} is not in the latest report", out)
        self.assertIn(f"pid {live_pid}: refused:", out)
        self.assertIn("only candidates can be stopped", out)
        self.assertIn("pid 61099: refused:", out)
        self.assertIn("pid 999991: refused: pid 999991 is not in the latest report", out)

        # Neither real child was signalled
        self.assertTrue(fakeproc.pid_alive(live_pid))
        self.assertTrue(fakeproc.pid_alive(old_cand_pid))
        self.assertEqual(len(self.read_ledger()), 4)

    def test_p6_refuses_when_command_line_or_start_time_changed_and_names_difference(self) -> None:
        cwd = self.work_dir / "reused"
        cwd.mkdir(parents=True)
        pid_cmd = self.start_owned_detached(
            [sys.executable, "-c", "import time; time.sleep(120)"], cwd
        )
        pid_start = self.start_owned_detached(
            [sys.executable, "-c", "import time; time.sleep(120)"], cwd
        )

        orig_start_cmd = "Thu Nov 19 20:00:00 2026"
        orig_start_time = "Thu Nov 19 21:00:00 2026"
        self.write_job("done", id="job-reuse", state="finished", cwd=str(cwd))
        self.fake.mark_real([pid_cmd, pid_start])
        self.fake.set_ps(
            [
                fakeproc.ps_row(pid_cmd, 1, "python3 worker-a.py", elapsed=3600, started=orig_start_cmd),
                fakeproc.ps_row(pid_start, 1, "python3 worker-b.py", elapsed=3600, started=orig_start_time),
            ]
        )
        self.fake.set_lsof({pid_cmd: str(cwd), pid_start: str(cwd)}, {})
        self.save_scan_snapshot("20261120T100000Z")

        # Simulate pid reuse right before stop-process re-checks via `ps -p`
        self.fake.set_ps_now(
            [
                fakeproc.ps_row(pid_cmd, 1, "postgres: writer", elapsed=60, started=orig_start_cmd),
                fakeproc.ps_row(pid_start, 1, "python3 worker-b.py", elapsed=60, started="Fri Nov 20 10:05:00 2026"),
            ]
        )

        rc, out = self.invoke_stop([pid_cmd, pid_start])
        self.assertEqual(rc, 1)
        self.assertIn("command line changed: report 'python3 worker-a.py', now 'postgres: writer'", out)
        self.assertIn(
            f"start time changed: report '{orig_start_time}', now 'Fri Nov 20 10:05:00 2026'",
            out,
        )
        self.assertTrue(fakeproc.pid_alive(pid_cmd))
        self.assertTrue(fakeproc.pid_alive(pid_start))

        entries = {row["pid"]: row for row in self.read_ledger()}
        self.assertIn("command line changed", str(entries[pid_cmd]["outcome"]))
        self.assertIn("start time changed", str(entries[pid_start]["outcome"]))


class TestStopExactPidAndStaticGuarantees(StopProcessTestCase):
    def test_p7_stops_exact_pid_leaves_siblings_alive_and_writes_one_ledger_line(self) -> None:
        cwd = self.work_dir / "siblings"
        cwd.mkdir(parents=True)
        identical_argv = [sys.executable, "-c", "import time; time.sleep(120)"]

        sib_1 = self.start_owned_detached(identical_argv, cwd)
        target = self.start_owned_detached(identical_argv, cwd)
        sib_2 = self.start_owned_detached(identical_argv, cwd)

        cmd_str = " ".join(identical_argv)
        self.write_job("fin", id="job-sib", state="finished", cwd=str(cwd))
        self.fake.mark_real([sib_1, target, sib_2])
        self.fake.set_ps(
            [
                fakeproc.ps_row(sib_1, 1, cmd_str, elapsed=3600, started="Fri Nov 20 08:00:00 2026"),
                fakeproc.ps_row(target, 1, cmd_str, elapsed=3600, started="Fri Nov 20 08:00:01 2026"),
                fakeproc.ps_row(sib_2, 1, cmd_str, elapsed=3600, started="Fri Nov 20 08:00:02 2026"),
            ]
        )
        self.fake.set_lsof({sib_1: str(cwd), target: str(cwd), sib_2: str(cwd)}, {})
        self.save_scan_snapshot("20261120T101000Z")

        rc, out = self.invoke_stop([target], grace=5.0)
        self.assertEqual(rc, 0, out)
        self.assertIn(f"pid {target}: stopped (SIGTERM)", out)

        self.assertFalse(fakeproc.pid_alive(target))
        self.assertTrue(fakeproc.pid_alive(sib_1))
        self.assertTrue(fakeproc.pid_alive(sib_2))

        ledger = self.read_ledger()
        self.assertEqual(len(ledger), 1)
        row = ledger[0]
        self.assertEqual(row["pid"], target)
        self.assertEqual(row["command"], cmd_str)
        self.assertEqual(row["start"], "Fri Nov 20 08:00:01 2026")
        self.assertEqual(row["owner"], "job job-sib")
        self.assertIn("stop (SIGTERM)", str(row["reason"]))
        self.assertEqual(row["outcome"], "stopped (SIGTERM)")

    def test_p7_static_slice_files_have_no_subprocess_or_pattern_killers(self) -> None:
        slice_src_files = [
            SRC_ROOT / "sweepsmith" / "procstate.py",
            SRC_ROOT / "sweepsmith" / "providers" / "processes.py",
            SRC_ROOT / "sweepsmith" / "commands" / "stop_process.py",
            SRC_ROOT / "sweepsmith" / "inuse.py",
        ]
        for path in slice_src_files:
            self.assertTrue(path.is_file(), f"missing {path}")
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            for bad_word in FORBIDDEN_PROC_BINS:
                self.assertNotIn(bad_word, lower, f"forbidden word {bad_word} in {path}")
            self.assertNotIn("killpg", lower, f"forbidden killpg in {path}")

            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(
                            alias.name,
                            "subprocess",
                            f"{path.name} must not import subprocess",
                        )
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotEqual(
                        node.module,
                        "subprocess",
                        f"{path.name} must not import from subprocess",
                    )
                elif (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and (node.value.id, node.attr) == ("os", "kill")
                ):
                    self.assertEqual(
                        path.name,
                        "stop_process.py",
                        f"only stop_process.py may call os.kill, found in {path}",
                    )

    def test_p10_ledger_and_stdout_contain_no_environment_or_command_secrets(self) -> None:
        cwd = self.work_dir / "secret-stop"
        cwd.mkdir(parents=True)
        child_env = dict(
            os.environ,
            SWEEP_SECRET_TOKEN=FAKE_TOKEN,
            SWEEP_SECRET_PASS=FAKE_PASS,
        )
        pid = self.start_owned_detached(
            [sys.executable, "-c", "import time; time.sleep(120)"],
            cwd,
            env=child_env,
        )

        raw_cmd = (
            f"{sys.executable} worker.py --token={FAKE_TOKEN} --password {FAKE_PASS}"
        )
        self.write_job("sec", id="job-sec", state="finished", pid=pid)
        self.fake.mark_real([pid])
        self.fake.set_ps(
            [fakeproc.ps_row(pid, 1, raw_cmd, elapsed=3600, started="Fri Nov 20 07:00:00 2026")]
        )
        self.fake.set_lsof({pid: str(cwd)}, {})
        snap = self.save_scan_snapshot("20261120T102000Z")

        rc, out = self.invoke_stop([pid], grace=5.0)
        self.assertEqual(rc, 0, out)
        self.assertFalse(fakeproc.pid_alive(pid))

        combined = (
            out
            + snap.read_text(encoding="utf-8")
            + self.ledger_path.read_text(encoding="utf-8")
        )
        for secret in (FAKE_TOKEN, FAKE_PASS, "SWEEP_SECRET_TOKEN", "SWEEP_SECRET_PASS"):
            self.assertNotIn(secret, combined)
        self.assertIn("--token=<redacted>", self.ledger_path.read_text(encoding="utf-8"))


class TestCliFlagsForceKillAndHelp(StopProcessTestCase):
    def test_p12_cli_rejects_missing_pid_all_and_names_without_signalling(self) -> None:
        bad_argvs = [
            ["stop-process"],
            ["stop-process", "--all"],
            ["stop-process", "--pid", "41001", "--all"],
            ["stop-process", "python3"],
            ["stop-process", "--pid", "python3"],
            ["stop-process", "--pid", "41001", "extra-name"],
        ]
        with mock.patch("os.kill") as kill_spy:
            for argv in bad_argvs:
                with (
                    self.subTest(argv=argv),
                    mock.patch("sys.stderr", new=io.StringIO()),
                    self.assertRaises(SystemExit) as cm,
                ):
                    cli_main(argv)
                self.assertNotEqual(cm.exception.code, 0)
            # --force-kill without matching --pid also exits non-zero without signalling
            out_buf = io.StringIO()
            with mock.patch("sys.stdout", new=out_buf):
                rc = cli_main(["stop-process", "--pid", "41001", "--force-kill", "41002"])
            self.assertNotEqual(rc, 0)
            kill_spy.assert_not_called()

    def test_p12_sigkill_happens_only_with_explicit_force_kill_per_pid(self) -> None:
        cwd = self.work_dir / "ignore-term"
        cwd.mkdir(parents=True)
        ready_a = cwd / "ready-a"
        ready_b = cwd / "ready-b"
        ignore_code = (
            "import pathlib, signal, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "pathlib.Path(sys.argv[1]).write_text('ready')\n"
            "time.sleep(120)\n"
        )
        pid_a = self.start_owned_detached([sys.executable, "-c", ignore_code, str(ready_a)], cwd)
        pid_b = self.start_owned_detached([sys.executable, "-c", ignore_code, str(ready_b)], cwd)
        self.assertTrue(_wait_file(ready_a))
        self.assertTrue(_wait_file(ready_b))

        self.write_job("ign", id="job-ign", state="finished", cwd=str(cwd))
        self.fake.mark_real([pid_a, pid_b])
        self.fake.set_ps(
            [
                fakeproc.ps_row(pid_a, 1, "python3 stubborn-a.py", elapsed=3600, started="Fri Nov 20 06:00:00 2026"),
                fakeproc.ps_row(pid_b, 1, "python3 stubborn-b.py", elapsed=3600, started="Fri Nov 20 06:00:01 2026"),
            ]
        )
        self.fake.set_lsof({pid_a: str(cwd), pid_b: str(cwd)}, {})
        self.save_scan_snapshot("20261120T103000Z")

        # 1. Without --force-kill: SIGTERM is ignored, never escalates, process stays alive
        rc1, out1 = self.invoke_stop([pid_a], grace=0.2)
        self.assertEqual(rc1, 1)
        self.assertIn("not escalated", out1)
        self.assertTrue(fakeproc.pid_alive(pid_a))

        # 2. With --force-kill pid_a only: pid_a gets SIGKILL after SIGTERM grace; pid_b stays alive
        rc2, out2 = self.invoke_stop([pid_a, pid_b], force_kill=[pid_a], grace=0.2)
        self.assertEqual(rc2, 1)  # pid_b was not force-killed and is still running
        self.assertIn(f"pid {pid_a}: stopped (SIGKILL, explicit --force-kill)", out2)
        self.assertIn(f"pid {pid_b}: still running", out2)
        self.assertFalse(fakeproc.pid_alive(pid_a))
        self.assertTrue(fakeproc.pid_alive(pid_b))

    def test_p13_help_lists_stop_process_and_scan_text_shows_confirm_required(self) -> None:
        root_help = build_parser().format_help()
        self.assertIn("stop-process", root_help)

        proc = subprocess.run(
            [sys.executable, "-m", "sweepsmith", "--help"],
            capture_output=True,
            text=True,
            env=dict(self.env, PYTHONPATH=str(SRC_ROOT)),
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("stop-process", proc.stdout)

        sub_proc = subprocess.run(
            [sys.executable, "-m", "sweepsmith", "stop-process", "--help"],
            capture_output=True,
            text=True,
            env=dict(self.env, PYTHONPATH=str(SRC_ROOT)),
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(sub_proc.returncode, 0, sub_proc.stderr)
        self.assertIn("--pid", sub_proc.stdout)
        self.assertIn("--force-kill", sub_proc.stdout)
        self.assertNotIn("--all", sub_proc.stdout)

        cwd = self.work_dir / "plain-text"
        cwd.mkdir(parents=True)
        self.write_job("done", id="job-plain", state="finished", cwd=str(cwd))
        self.fake.set_ps([fakeproc.ps_row(70001, 1, "python3 orphan_worker.py", elapsed=3600)])
        self.fake.set_lsof({70001: str(cwd)}, {})
        runner = self.fake.runner()
        ctx = ScanContext(
            roots=(self.work_dir,),
            rules=(),
            machine=MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner, home=self.home, roots=(self.work_dir,)),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=runner.env or {},
        )
        items = list(
            ProcessesProvider(
                sleep=lambda _s: None, clock=itertools.count(0.0, 3.0).__next__
            ).scan(ctx)
        )
        text = format_text(build_report(items, roots=ctx.roots))
        self.assertIn("candidate", text)
        self.assertIn("orphan", text)
        self.assertIn("orphan_worker.py", text)
        self.assertIn("confirm required", text)
        self.assertIn("//process/70001", text)


if __name__ == "__main__":
    unittest.main()
