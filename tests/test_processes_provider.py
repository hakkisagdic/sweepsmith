"""Acceptance tests P1-P5, P8-P10 for the read-only processes provider.

Most tests use fake `ps`/`lsof`/`launchctl`/`git` output (tests/fakeproc.py). The tests marked
real start their own short-lived processes (sleep or busy loops in a temporary folder), stop only
those by exact pid in addCleanup, and skip when this environment blocks real `ps` or `lsof`.
"""

from __future__ import annotations

import itertools
import json
import os
import plistlib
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

from sweepsmith.config import MachineConfig
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ActionKind, Cls, ScanContext, Verdict
from sweepsmith.procstate import (
    PS_FORMAT,
    parse_cputime,
    parse_etime,
    parse_launchctl_list,
    parse_lsof_cwd,
    parse_lsof_listen,
    parse_ps,
    redact_command,
    worktree_root_of,
)
from sweepsmith.providers import discover_providers
from sweepsmith.providers.processes import ProcessesProvider, get_provider
from sweepsmith.report import build_report, format_json, format_text
from sweepsmith.run import DisallowedCommandError, Runner, is_allowed_argv

ME = os.getpid()
FAKE_SECRET = "sk-live-" + "abcdefghijklmnop"
FAKE_PASSWORD = "hunter" + "2xyz"


class ProcessTestCase(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.fake = fakeproc.FakeProcs(self.tmp)
        self.jobs = self.state_dir / "jobs"
        self.jobs.mkdir()

    def provider(self, **kwargs: object) -> ProcessesProvider:
        # Fake clock: first call 0 s, second call 3 s, so a CPU sample spans exactly 3 s.
        return ProcessesProvider(
            sleep=lambda _s: None, clock=itertools.count(0.0, 3.0).__next__, **kwargs
        )

    def ctx(self, runner: Runner | None = None, roots: tuple[Path, ...] = ()) -> ScanContext:
        run = runner or self.fake.runner()
        return ScanContext(
            roots=roots,
            rules=(),
            machine=MachineConfig(),
            runner=run,
            inuse=InUseChecker(run),
            now=time.time(),
            home=self.home,
            state_dir=self.state_dir,
            env={},
            warnings=[],
        )

    def scan(self, provider: ProcessesProvider | None = None, **ctx_args: object):
        ctx = self.ctx(**ctx_args)  # type: ignore[arg-type]
        items = list((provider or self.provider()).scan(ctx))
        return {it.to_dict()["process"]["pid"]: it for it in items if "process" in it.to_dict()}

    def job(self, name: str, **fields: object) -> None:
        (self.jobs / f"{name}.json").write_text(json.dumps(fields), encoding="utf-8")

    def folder(self, name: str) -> Path:
        path = self.work_dir / name
        path.mkdir(parents=True, exist_ok=True)
        return path


class TestOrphans(ProcessTestCase):
    def orphan(self, pid: int = 41001, elapsed: float = 3600.0) -> Path:
        cwd = self.folder(f"orphan-{pid}")
        self.fake.set_ps([fakeproc.ps_row(pid, 1, "python3 worker.py", elapsed=elapsed)])
        self.fake.set_lsof({pid: str(cwd)}, {})
        return cwd

    def test_p1_orphan_without_owner_is_reported_not_a_candidate(self) -> None:
        self.orphan()
        item = self.scan()[41001]
        detail = item.to_dict()["process"]
        self.assertEqual(item.kind, "orphan")
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn("unknown owner", item.verdict_label)
        self.assertEqual(detail["kind"], "orphan")
        self.assertIn("orphan", detail["flags"])
        self.assertIn("unknown-owner", detail["flags"])
        self.assertIsNone(item.owner)
        self.assertEqual(item.action.kind, ActionKind.REPORT)
        self.assertEqual(item.undo, "cannot be undone; confirm required")

    def test_p2_finished_job_record_makes_a_candidate(self) -> None:
        cwd = self.orphan()
        self.job("j7", id="job-7", state="finished", cwd=str(cwd))
        item = self.scan()[41001]
        self.assertEqual(item.verdict, Verdict.CANDIDATE)
        self.assertEqual(item.owner, "job job-7")
        self.assertEqual(item.cls, Cls.UNKNOWN)
        self.assertIn("confirm required", item.undo)
        self.assertEqual(item.action.kind, ActionKind.COMMAND)
        self.assertEqual(item.action.argv, ("sweepsmith", "stop-process", "--pid", "41001"))
        self.assertIn("stop (SIGTERM)", item.reason)

    def test_p2_running_job_record_keeps_the_process(self) -> None:
        self.orphan()
        self.job("j7", id="job-7", state="running", pid=41001)
        item = self.scan()[41001]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn("owned by running job job-7", item.verdict_label)
        self.assertIn("owned-running", item.to_dict()["process"]["flags"])

    def test_job_record_matches_through_a_parent_pid_and_a_session_argument(self) -> None:
        self.fake.set_ps(
            [
                fakeproc.ps_row(41010, 1, "python3 runner.py", elapsed=3600),
                fakeproc.ps_row(41011, 41010, "python3 child.py", elapsed=3600),
                fakeproc.ps_row(41012, 1, "agent --session abc-123", elapsed=3600),
            ]
        )
        cwd = self.folder("shared")
        self.fake.set_lsof({41010: str(cwd), 41012: str(cwd)}, {})
        self.job("a", id="a", state="running", pid=41010)
        self.job("b", id="b", state="finished", session="abc-123")
        items = self.scan()
        self.assertIn("owned by running job a", items[41010].verdict_label)
        self.assertEqual(items[41012].verdict, Verdict.CANDIDATE)
        self.assertNotIn(41011, items)  # not an orphan itself

    def test_unknown_job_state_and_unreadable_record_are_unsure(self) -> None:
        cwd = self.orphan()
        self.job("odd", id="odd", state="weird", cwd=str(cwd))
        item = self.scan()[41001]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertTrue(item.reason.startswith("unsure:"))
        (self.jobs / "odd.json").write_text(json.dumps({"id": "ok", "state": "finished", "cwd": str(cwd)}))
        (self.jobs / "bad.json").write_text("{not json")
        item = self.scan()[41001]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertTrue(item.reason.startswith("unsure:"))
        self.assertIn("bad.json", item.reason)

    def test_p5_removed_worktree_is_named_and_is_a_candidate(self) -> None:
        gone = self.tmp / "team" / "s2" / "wt" / "gone-wt"
        self.fake.set_ps([fakeproc.ps_row(42001, 1, "node --test", elapsed=3600)])
        self.fake.set_lsof({42001: str(gone / "src")}, {})
        item = self.scan()[42001]
        self.assertEqual(item.verdict, Verdict.CANDIDATE)
        self.assertEqual(item.owner, "worktree gone-wt")
        self.assertIn("worktree gone-wt no longer exists", item.reason)

    def test_p5_worktree_missing_from_git_list_versus_registered(self) -> None:
        stale = self.tmp / "team" / "s2" / "wt" / "stale-wt"
        stale.mkdir(parents=True)
        self.fake.set_ps([fakeproc.ps_row(42002, 1, "node --test", elapsed=3600)])
        self.fake.set_lsof({42002: str(stale)}, {})
        self.fake.set_git(f"worktree {self.tmp}/other\nHEAD abc\n\n", 0)
        item = self.scan()[42002]
        self.assertEqual(item.verdict, Verdict.CANDIDATE)
        self.assertIn("worktree stale-wt is not in git worktree list", item.reason)
        self.fake.set_git(f"worktree {stale}\nHEAD abc\n\n", 0)
        item = self.scan()[42002]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn("worktree stale-wt still exists", item.reason)

    def test_p8_recent_process_is_never_a_candidate(self) -> None:
        cwd = self.orphan(elapsed=300.0)
        self.job("j", id="j", state="finished", cwd=str(cwd))
        item = self.scan()[41001]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn("recent", item.to_dict()["process"]["flags"])
        self.assertIn("recent", item.verdict_label)

    def test_p8_tool_itself_and_its_parents_are_never_listed(self) -> None:
        cwd = self.folder("self")
        rows = [
            fakeproc.ps_row(ME, 77000, "python3 -m sweepsmith", elapsed=3600),
            fakeproc.ps_row(77000, 1, "zsh", elapsed=3600),
            fakeproc.ps_row(os.getppid(), 1, "parent", elapsed=3600),
            fakeproc.ps_row(41020, 1, "python3 other.py", elapsed=3600),
        ]
        self.fake.set_ps(rows)
        self.fake.set_lsof({ME: str(cwd), 77000: str(cwd), os.getppid(): str(cwd), 41020: str(cwd)}, {})
        self.job("all", id="all", state="finished", cwd=str(cwd))
        items = self.scan()
        self.assertEqual(set(items), {41020})
        self.assertEqual(items[41020].verdict, Verdict.CANDIDATE)

    def test_same_terminal_session_is_never_listed(self) -> None:
        cwd = self.folder("tty")
        self.fake.set_ps(
            [
                fakeproc.ps_row(ME, 77000, "python3 -m sweepsmith", elapsed=3600, tty="ttys042"),
                fakeproc.ps_row(41030, 1, "python3 sibling.py", elapsed=3600, tty="ttys042"),
            ]
        )
        self.fake.set_lsof({41030: str(cwd)}, {})
        self.assertEqual(self.scan(), {})

    def test_other_users_processes_are_ignored(self) -> None:
        cwd = self.folder("other-user")
        self.fake.set_ps([fakeproc.ps_row(41040, 1, "daemon", elapsed=3600, uid=os.getuid() + 1)])
        self.fake.set_lsof({41040: str(cwd)}, {})
        self.assertEqual(self.scan(), {})

    def test_launchd_running_label_keeps_and_stopped_label_is_finished(self) -> None:
        cwd = self.folder("launchd")
        self.fake.set_launchctl("PID\tStatus\tLabel\n61001\t0\tdev.example.worker\n-\t0\tdev.example.idle\n")
        program = ["/usr/bin/python3", f"{cwd}/job.py"]
        agents = self.home / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        (agents / "dev.example.idle.plist").write_bytes(
            plistlib.dumps({"Label": "dev.example.idle", "ProgramArguments": program})
        )
        self.fake.set_ps(
            [
                fakeproc.ps_row(61001, 1, f"/usr/bin/python3 {cwd}/live.py", elapsed=3600),
                fakeproc.ps_row(61002, 1, " ".join(program), elapsed=3600),
            ]
        )
        self.fake.set_lsof({61001: str(cwd), 61002: str(cwd)}, {})
        items = self.scan()
        self.assertIn("owned by running launchd dev.example.worker", items[61001].verdict_label)
        self.assertEqual(items[61002].verdict, Verdict.CANDIDATE)
        self.assertEqual(items[61002].owner, "launchd dev.example.idle")

    def test_malformed_plist_is_skipped_with_one_warning_and_the_scan_finishes(self) -> None:
        cwd = self.folder("launchd-bad")
        self.fake.set_launchctl("PID\tStatus\tLabel\n-\t0\tdev.example.idle\n")
        agents = self.home / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        (agents / "broken.plist").write_text("<?xml version='1.0'?><plist><dict><key>", encoding="utf-8")
        (agents / "list.plist").write_bytes(plistlib.dumps(["not", "a", "dict"]))
        program = ["/usr/bin/python3", f"{cwd}/job.py"]
        (agents / "dev.example.idle.plist").write_bytes(
            plistlib.dumps({"Label": "dev.example.idle", "ProgramArguments": program})
        )
        self.fake.set_ps([fakeproc.ps_row(61002, 1, " ".join(program), elapsed=3600)])
        self.fake.set_lsof({61002: str(cwd)}, {})
        ctx = self.ctx()
        items = {
            it.to_dict()["process"]["pid"]: it
            for it in self.provider().scan(ctx)
            if "process" in it.to_dict()
        }
        self.assertEqual(items[61002].owner, "launchd dev.example.idle")
        broken = [w for w in ctx.warnings if "broken.plist" in w]
        self.assertEqual(broken, ["skipped unreadable plist: Library/LaunchAgents/broken.plist"])
        self.assertTrue(all(str(self.home) not in w for w in ctx.warnings))

    def test_failed_launchctl_makes_candidates_unsure(self) -> None:
        cwd = self.orphan()
        self.job("j", id="j", state="finished", cwd=str(cwd))
        failing = self.fake.bin / "launchctl"
        failing.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
        item = self.scan()[41001]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertTrue(item.reason.startswith("unsure: launchctl list failed"))

    def test_scan_roots_give_an_owner_only_outside_temporary_folders(self) -> None:
        project = self.home / "proj" / "wt-less"
        project.mkdir(parents=True)
        started = "Fri Nov 20 08:00:00 2026"
        self.fake.set_ps(
            [
                fakeproc.ps_row(43001, 1, "/opt/tool/bin/tool --serve", elapsed=3600, started=started),
                fakeproc.ps_row(43002, 5, "python3 spin.py", elapsed=1800, cputime=1700, cpu=95, started=started),
            ],
            [
                fakeproc.ps_row(43001, 1, "/opt/tool/bin/tool --serve", elapsed=3603, started=started),
                fakeproc.ps_row(43002, 5, "python3 spin.py", elapsed=1803, cputime=1703, cpu=95, started=started),
            ],
        )
        self.fake.set_lsof({43001: str(project), 43002: str(project)}, {})
        items = self.scan(roots=(project,))
        self.assertNotIn(43001, items)  # not an orphan: its folder is not temporary
        self.assertEqual(items[43002].owner, "project wt-less")
        self.assertEqual(items[43002].verdict, Verdict.KEEP)
        self.assertIn("owner project wt-less still exists", items[43002].reason)

    def test_empty_path_does_not_leak_host_launchctl(self) -> None:
        cwd = self.orphan()
        self.job("j", id="j", state="finished", cwd=str(cwd))
        failing = self.fake.bin / "launchctl"
        failing.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
        failing.chmod(0o755)
        runner = Runner(timeout=20.0, env={"PATH": "", "FAKEPROC_DATA": str(self.fake.data)})
        runner_with_bins = Runner(
            timeout=20.0, env={"PATH": str(self.fake.bin), "FAKEPROC_DATA": str(self.fake.data)}
        )
        # Ensure we use fake ps/lsof while keeping host PATH containing self.fake.bin for leak check
        def run_with_empty_path(argv, *, timeout=None, cwd=None):
            return runner_with_bins.run(argv, timeout=timeout, cwd=cwd)

        runner.run = run_with_empty_path  # type: ignore[method-assign]
        ctx = ScanContext(
            roots=(),
            rules=(),
            machine=MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner),
            now=time.time(),
            home=self.home,
            state_dir=self.state_dir,
            env={"PATH": ""},
            warnings=[],
        )
        with mock.patch.dict(os.environ, {"PATH": str(self.fake.bin)}):
            items = {
                it.to_dict()["process"]["pid"]: it
                for it in self.provider().scan(ctx)
                if "process" in it.to_dict()
            }
        self.assertEqual(items[41001].verdict, Verdict.CANDIDATE)

    def test_ps_failure_gives_one_unsure_item(self) -> None:
        (self.fake.bin / "ps").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        items = list(self.provider().scan(self.ctx()))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].verdict, Verdict.KEEP)
        self.assertTrue(items[0].reason.startswith("unsure:"))


class TestRunawayAndDevServers(ProcessTestCase):
    def runaway(self, *, elapsed=1800.0, cpu0=1700.0, cpu1=1703.0, tty="??", ports=()) -> dict:
        row = lambda cpu: fakeproc.ps_row(51001, 5, "python3 spin.py", elapsed=elapsed, cputime=cpu, cpu=95, tty=tty)
        self.fake.set_ps([row(cpu0)], [row(cpu1)])
        self.fake.set_lsof({51001: str(self.folder("spin"))}, {51001: list(ports)} if ports else {})
        return self.scan()

    def test_p3_busy_loop_above_threshold_is_runaway(self) -> None:
        item = self.runaway()[51001]
        detail = item.to_dict()["process"]
        self.assertEqual(detail["kind"], "runaway")
        self.assertIn("runaway", detail["flags"])
        self.assertAlmostEqual(detail["cpu_now_pct"], 100.0, places=0)
        self.assertEqual(item.verdict, Verdict.KEEP)  # no owner proof

    def test_p3_runaway_with_a_finished_owner_is_a_candidate(self) -> None:
        self.job("j", id="j", state="finished", pid=51001)
        item = self.runaway()[51001]
        self.assertEqual(item.verdict, Verdict.CANDIDATE)

    def test_p3_not_runaway_when_under_threshold_or_port_or_tty_or_young(self) -> None:
        cases = {
            "second sample low": {"cpu1": 1700.3},
            "lifetime low": {"cpu0": 100.0, "cpu1": 103.0},
            "has a port": {"ports": (8080,)},
            "has a tty": {"tty": "ttys099"},
            "too young": {"elapsed": 120.0, "cpu0": 119.0, "cpu1": 122.0},
        }
        for name, kwargs in cases.items():
            with self.subTest(name):
                self.assertEqual(self.runaway(**kwargs), {})

    def test_p4_idle_dev_server_is_reported_with_age_and_port(self) -> None:
        cwd = self.folder("web")
        row = fakeproc.ps_row(52001, 5, "node vite --port 5173", elapsed=8 * 3600, cputime=20)
        self.fake.set_ps([row])
        self.fake.set_lsof({52001: str(cwd)}, {52001: [5173]})
        item = self.scan()[52001]
        detail = item.to_dict()["process"]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn("dev server, idle 8.0 h, port 5173", item.reason)
        self.assertEqual(detail["kind"], "dev-server")
        self.assertEqual(detail["ports"], [5173])
        self.assertIn("idle-dev-server", detail["flags"])

    def test_p4_dev_server_needs_an_existing_folder_age_and_idle_cpu(self) -> None:
        cwd = self.folder("web")
        base = {"elapsed": 8 * 3600, "cputime": 20.0}
        cases = {
            "young": (fakeproc.ps_row(52002, 5, "node vite", elapsed=3 * 3600, cputime=5), str(cwd)),
            "busy": (fakeproc.ps_row(52002, 5, "node vite", elapsed=8 * 3600, cputime=20000), str(cwd)),
            "folder gone": (fakeproc.ps_row(52002, 5, "node vite", **base), str(cwd / "missing")),
        }
        for name, (row, where) in cases.items():
            with self.subTest(name):
                self.fake.set_ps([row])
                self.fake.set_lsof({52002: where}, {52002: [5173]})
                self.assertEqual(self.scan(), {})

    def test_p4_dev_server_with_a_finished_owner_becomes_a_candidate(self) -> None:
        cwd = self.folder("web")
        self.fake.set_ps([fakeproc.ps_row(52003, 5, "node vite", elapsed=8 * 3600, cputime=20)])
        self.fake.set_lsof({52003: str(cwd)}, {52003: [5173]})
        self.job("done", id="session-9", state="finished", cwd=str(cwd))
        self.assertEqual(self.scan()[52003].verdict, Verdict.CANDIDATE)

    def test_linux_question_mark_tty_is_no_tty_even_when_scanner_has_no_tty(self) -> None:
        orphan_cwd = self.folder("linux-orphan")
        spin_cwd = self.folder("linux-spin")
        web_cwd = self.folder("linux-web")
        started = "Fri Nov 20 08:00:00 2026"
        snap0 = [
            fakeproc.ps_row(ME, 1, "python3 -m unittest", elapsed=60, tty="?", started=started),
            fakeproc.ps_row(53001, 1, "python3 worker.py", elapsed=3600, tty="?", started=started),
            fakeproc.ps_row(
                53002, 5, "python3 spin.py", elapsed=1800, cputime=1700, cpu=95, tty="?", started=started
            ),
            fakeproc.ps_row(
                53003, 5, "node vite", elapsed=8 * 3600, cputime=20, tty="?", started=started
            ),
            fakeproc.ps_row(
                53004, 5, "python3 busy_tty.py", elapsed=1800, cputime=1700, cpu=95, tty="pts/1", started=started
            ),
        ]
        snap1 = [
            fakeproc.ps_row(ME, 1, "python3 -m unittest", elapsed=63, tty="?", started=started),
            fakeproc.ps_row(53001, 1, "python3 worker.py", elapsed=3603, tty="?", started=started),
            fakeproc.ps_row(
                53002, 5, "python3 spin.py", elapsed=1803, cputime=1703, cpu=95, tty="?", started=started
            ),
            fakeproc.ps_row(
                53003, 5, "node vite", elapsed=8 * 3600 + 3, cputime=20, tty="?", started=started
            ),
            fakeproc.ps_row(
                53004, 5, "python3 busy_tty.py", elapsed=1803, cputime=1703, cpu=95, tty="pts/1", started=started
            ),
        ]
        self.fake.set_ps(snap0, snap1)
        self.fake.set_lsof(
            {53001: str(orphan_cwd), 53002: str(spin_cwd), 53003: str(web_cwd), 53004: str(spin_cwd)},
            {53003: [5173]},
        )
        items = self.scan()
        self.assertEqual(items[53001].to_dict()["process"]["kind"], "orphan")
        self.assertEqual(items[53002].to_dict()["process"]["kind"], "runaway")
        self.assertEqual(items[53003].to_dict()["process"]["kind"], "dev-server")
        self.assertNotIn(53004, items)

        # Same real Linux TTY (pts/0 == pts/0) is still excluded
        self.fake.set_ps(
            [
                fakeproc.ps_row(ME, 1, "python3 -m unittest", elapsed=60, tty="pts/0", started=started),
                fakeproc.ps_row(53005, 1, "python3 sibling.py", elapsed=3600, tty="pts/0", started=started),
            ]
        )
        self.fake.set_lsof({53005: str(orphan_cwd)}, {})
        self.assertEqual(self.scan(), {})


class TestNoSecretsAndReadOnly(ProcessTestCase):
    def test_p10_command_secrets_never_reach_the_report(self) -> None:
        cwd = self.folder("secret")
        command = f"python3 serve.py --token={FAKE_SECRET} --password {FAKE_PASSWORD} API_KEY=abc {FAKE_SECRET}"
        self.fake.set_ps([fakeproc.ps_row(44001, 1, command, elapsed=3600)])
        self.fake.set_lsof({44001: str(cwd)}, {})
        items = list(self.provider().scan(self.ctx()))
        report = build_report(items, roots=[self.tmp])
        text = format_json(report) + format_text(report)
        for secret in (FAKE_SECRET, FAKE_PASSWORD, "abc "):
            self.assertNotIn(secret, text)
        self.assertIn("--token=<redacted>", text)
        self.assertIn("python3 serve.py", text)

    def test_redact_command(self) -> None:
        out = redact_command(f"run  --api-key {FAKE_SECRET} -p 5 SECRET_VALUE=x Authorization: Bearer {FAKE_PASSWORD}")
        self.assertEqual(out, "run --api-key <redacted> -p 5 SECRET_VALUE=<redacted> Authorization: Bearer <redacted>")

    def test_p9_scan_writes_nothing(self) -> None:
        cwd = self.folder("quiet")
        self.fake.set_ps([fakeproc.ps_row(45001, 1, "python3 w.py", elapsed=3600)])
        self.fake.set_lsof({45001: str(cwd)}, {})
        self.job("j", id="j", state="finished", cwd=str(cwd))
        before = helpers.snapshot_tree(self.tmp)
        list(self.provider().scan(self.ctx()))
        # The fake ps keeps a call counter in its own data folder; everything else is unchanged.
        after = helpers.snapshot_tree(self.tmp)
        changed = {k for k in after if before.get(k) != after[k]} - {
            "fakeproc-data",
            "fakeproc-data/ps.count",
        }
        self.assertEqual(changed, set())

    def test_report_json_carries_the_process_details(self) -> None:
        cwd = self.folder("json")
        self.fake.set_ps([fakeproc.ps_row(45002, 1, "python3 w.py", elapsed=3600, rss_kb=2048)])
        self.fake.set_lsof({45002: str(cwd)}, {})
        report = build_report(self.provider().scan(self.ctx()), roots=[self.tmp])
        data = json.loads(format_json(report))
        entry = next(i for i in data["items"] if i["provider"] == "processes")
        self.assertEqual(entry["kind"], "orphan")
        self.assertEqual(entry["size_bytes"], 2048 * 1024)
        self.assertEqual(entry["path"], "//process/45002")
        self.assertEqual(entry["undo"], "cannot be undone; confirm required")
        for key in ("pid", "ppid", "start", "elapsed_s", "cpu_pct", "rss_kb", "tty", "command", "cwd", "ports", "kind", "owner", "flags"):
            self.assertIn(key, entry["process"])
        self.assertEqual(entry["process"]["cwd"], str(cwd))

        text_report = format_text(report)
        self.assertIn("//process/45002", text_report)
        self.assertIn("orphan", text_report)
        self.assertIn("python3 w.py", text_report)
        self.assertIn("confirm required", text_report)

        doc_text = (Path(__file__).resolve().parent.parent / "docs" / "REPORT.md").read_text(encoding="utf-8")
        for key in ("items[].process", "ppid", "elapsed_s", "cpu_now_pct", "rss_kb", "ports", "owner_state", "confirm required"):
            self.assertIn(key, doc_text)


class TestParsingAndAllowlist(unittest.TestCase):
    def test_parse_ps_row_with_all_columns(self) -> None:
        line = fakeproc.ps_row(7, 1, "/bin/x  --flag  value", elapsed=90061, cputime=61.5, cpu=3.0, rss_kb=10, tty="ttys001")
        (row,) = parse_ps(line)
        self.assertEqual((row.pid, row.ppid, row.tty), (7, 1, "ttys001"))
        self.assertEqual(row.elapsed_s, 90061)
        self.assertAlmostEqual(row.cputime_s, 61.5)
        self.assertEqual(row.command, "/bin/x --flag value")
        self.assertEqual(parse_ps("garbage line\n"), [])

    def test_parse_ps_linux_procps_format(self) -> None:
        text = (
            "  8920      1  1000 Mon Dec 28 03:08:40 2026       00:02 00:00:03  0.0  1234 Ss   ?        /usr/bin/python3 -c pass\n"
            "  8921   8920  1000 Mon Dec 28 03:08:40 2026       00:02 00:00:03  0.0  1234 Rl+  pts/0    node server.js\n"
        )
        rows = parse_ps(text)
        self.assertEqual(len(rows), 2)
        self.assertFalse(rows[0].has_tty)
        self.assertEqual(rows[0].tty, "?")
        self.assertEqual(rows[0].cputime_s, 3.0)
        self.assertTrue(rows[1].has_tty)
        self.assertEqual(rows[1].tty, "pts/0")
        self.assertEqual(rows[1].cputime_s, 3.0)

    def test_time_formats(self) -> None:
        self.assertEqual(parse_etime("1-02:03:04"), 93784)
        self.assertEqual(parse_etime("05:09"), 309)
        self.assertEqual(parse_etime("3:04:05"), 11045)
        self.assertAlmostEqual(parse_cputime("1:02.50"), 62.5)

    def test_lsof_and_launchctl_parsing(self) -> None:
        self.assertEqual(parse_lsof_cwd("p10\nn/a/b\np11\nn/c d\n"), {10: "/a/b", 11: "/c d"})
        self.assertEqual(parse_lsof_listen("p10\nn*:5173\nn[::1]:8000\np11\nn127.0.0.1:80\n"), {10: [5173, 8000], 11: [80]})
        rows = parse_launchctl_list("PID\tStatus\tLabel\n12\t0\ta.b\n-\t0\tc.d\n")
        self.assertEqual(rows, [(12, "a.b"), (None, "c.d")])

    def test_worktree_root_of_takes_the_innermost_layout_match(self) -> None:
        self.assertEqual(worktree_root_of("/x/team/s2/wt/job-1/src/a"), "/x/team/s2/wt/job-1")
        self.assertEqual(worktree_root_of("/x/wt/outer/wt/inner/deep"), "/x/wt/outer/wt/inner")
        self.assertEqual(worktree_root_of("/home/u/.claude/worktrees/n/x"), "/home/u/.claude/worktrees/n")
        self.assertIsNone(worktree_root_of("/x/project/src"))
        self.assertIsNone(worktree_root_of("/x/wt"))

    def test_run_allowlist_has_the_read_only_forms_and_refuses_the_rest(self) -> None:
        allowed = [
            ["ps", "-ww", "-ax", "-o", PS_FORMAT],
            ["ps", "-ww", "-A", "-o", PS_FORMAT],
            ["ps", "-ww", "-p", "123", "-o", PS_FORMAT],
            ["launchctl", "list"],
            ["lsof", "-a", "-p", "1,2", "-d", "cwd", "-Fpn"],
            ["lsof", "-iTCP", "-sTCP:LISTEN", "-nP", "-Fpn"],
        ]
        refused = [
            ["ps", "-E", "-o", "pid="],
            ["ps", "-axE", "-o", "pid="],
            ["ps", "e", "-o", "pid="],
            ["ps", "-ww", "-ax"],
            ["ps", "-p", "1;2", "-o", "pid="],
            ["ps", "-o", "pid=;x"],
            ["launchctl", "unload", "x"],
            ["launchctl", "kill", "9", "system/x"],
            ["launchctl"],
        ]
        for argv in allowed:
            self.assertTrue(is_allowed_argv(argv), argv)
        for argv in refused:
            self.assertFalse(is_allowed_argv(argv), argv)
            with self.assertRaises(DisallowedCommandError):
                Runner().run(argv)

    def test_provider_is_discovered(self) -> None:
        self.assertTrue(any(isinstance(p, ProcessesProvider) for p in discover_providers()))
        self.assertIsInstance(get_provider(), ProcessesProvider)


@unittest.skipUnless(fakeproc.real_tools_work(), "real ps/lsof are blocked in this environment")
class TestRealProcesses(ProcessTestCase):
    """The test starts its own processes; the provider reads them with the real tools."""

    def real_scan(self, **kwargs: object):
        provider = ProcessesProvider(sample_seconds=1.1, **kwargs)  # type: ignore[arg-type]
        return self.scan(provider, runner=Runner(timeout=30.0))

    def scan_until(self, pid: int, attempts: int = 5, **kwargs: object):
        """Scan until `pid` is reported; a loaded machine can miss a sample window."""
        items = {}
        for _ in range(attempts):
            items = self.real_scan(**kwargs)
            if pid in items:
                break
            time.sleep(1.0)
        return items

    def start_detached(self, argv, cwd: Path, env=None) -> int:
        pid = fakeproc.start_detached(argv, cwd, env)
        self.addCleanup(fakeproc.stop_own, pid)
        return pid

    def start_child(self, argv, cwd: Path, env=None, **kw):
        child = fakeproc.start_child(argv, cwd, env)
        self.addCleanup(child.wait)
        self.addCleanup(fakeproc.stop_own, child.pid)
        return child

    def test_p1_p2_double_forked_orphan_in_a_temporary_folder(self) -> None:
        cwd = Path(self.folder("orphan-real")).resolve()
        pid = self.start_detached([sys.executable, "-c", "import time; time.sleep(120)"], cwd)
        time.sleep(1.5)
        item = self.scan_until(pid, recent_seconds=1.0)[pid]
        self.assertEqual(item.to_dict()["process"]["ppid"], 1)
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn("unknown owner", item.verdict_label)

        self.job("real", id="real-1", state="finished", pid=pid)
        item = self.scan_until(pid, recent_seconds=1.0)[pid]
        self.assertEqual(item.verdict, Verdict.CANDIDATE)
        self.job("real", id="real-1", state="running", pid=pid)
        item = self.scan_until(pid, recent_seconds=1.0)[pid]
        self.assertIn("owned by running job real-1", item.verdict_label)

    def test_p3_real_busy_loop_runaway_and_exceptions(self) -> None:
        cwd = self.folder("spin-real")
        busy = [sys.executable, "-c", "while True: pass"]
        spinner = self.start_child(busy, cwd)
        sleeper = self.start_child([sys.executable, "-c", "import time; time.sleep(120)"], cwd)
        server = self.start_child(
            [sys.executable, "-c", "import socket,time\ns=socket.socket();s.bind(('127.0.0.1',0));s.listen()\nwhile True: sum(range(1000))"],
            cwd,
        )
        time.sleep(3.2)
        items = self.scan_until(spinner.pid, runaway_seconds=2.0, cpu_threshold=5.0)
        self.assertEqual(items[spinner.pid].to_dict()["process"]["kind"], "runaway")
        self.assertNotIn(sleeper.pid, items)
        self.assertNotIn(server.pid, items)  # busy but listening

    def test_p4_real_listening_dev_server_is_idle_and_never_a_candidate(self) -> None:
        cwd = self.folder("web-real")
        code = "import socket,time\ns=socket.socket();s.bind(('127.0.0.1',0));s.listen()\nprint(s.getsockname()[1],flush=True)\ntime.sleep(120)"
        child = subprocess.Popen(
            [sys.executable, "-c", code], cwd=str(cwd), stdout=subprocess.PIPE, start_new_session=True,
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
        )
        self.addCleanup(child.wait)
        self.addCleanup(child.stdout.close)
        self.addCleanup(fakeproc.stop_own, child.pid)
        port = int(child.stdout.readline())
        time.sleep(3.2)
        item = self.scan_until(child.pid, idle_dev_server_seconds=2.0)[child.pid]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn("dev server, idle", item.reason)
        self.assertIn(f"port {port}", item.reason)

    def test_p9_p10_real_scan_changes_nothing_and_shows_no_environment(self) -> None:
        cwd = Path(self.folder("quiet-real")).resolve()
        env = dict(os.environ, SWEEP_FAKE_TOKEN=FAKE_SECRET, PATH=os.environ.get("PATH", ""))
        pid = self.start_detached([sys.executable, "-c", "import time; time.sleep(120)"], cwd, env)
        time.sleep(1.5)

        def table() -> str:
            return subprocess.run(
                ["ps", "-ww", "-p", str(pid), "-o", "pid=,lstart=,stat=,command="],
                capture_output=True, text=True, check=False,
            ).stdout

        tree_before, table_before = helpers.snapshot_tree(self.tmp), table()
        provider = ProcessesProvider(sample_seconds=1.0, recent_seconds=1.0)
        items = list(provider.scan(self.ctx(Runner(timeout=30.0))))
        self.assertEqual(helpers.snapshot_tree(self.tmp), tree_before)
        self.assertEqual(table(), table_before)
        report = build_report(items, roots=[self.tmp])
        output = format_json(report) + format_text(report)
        self.assertIn(f"//process/{pid}", output)
        self.assertNotIn(FAKE_SECRET, output)
        self.assertNotIn("SWEEP_FAKE_TOKEN", output)


if __name__ == "__main__":
    unittest.main()
