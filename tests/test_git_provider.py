"""Tests for the read-only git provider and git state classifier (G1-G9)."""

from __future__ import annotations

import ast
import json
import os
import time
import unittest
from pathlib import Path

try:
    import fakegit
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakegit, helpers

import itertools

from sweepsmith.config import MachineConfig, load_machine_config
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ActionKind, Cls, ScanContext, Verdict
from sweepsmith.providers.git import GitProvider
from sweepsmith.report import build_report, format_json, format_text
from sweepsmith.rules import load_default_rules, load_rules_text
from sweepsmith.run import Runner, RunResult, is_allowed_argv

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestGitProvider(helpers.SandboxTestCase):
    def _scan(
        self,
        *,
        roots: tuple[Path, ...],
        machine: MachineConfig | None = None,
        rules: tuple[object, ...] | None = None,
        env: dict[str, str] | None = None,
        real_mode: bool = False,
        timeout: float = 30.0,
        runner: Runner | None = None,
    ):
        run_env = self.env if env is None else env
        active_runner = Runner(timeout=timeout, env=run_env) if runner is None else runner
        inuse = InUseChecker(active_runner)
        if rules is None:
            loaded = load_default_rules()
            self.assertEqual(loaded.errors, ())
            active_rules = loaded.rules
        else:
            active_rules = tuple(rules)
        warnings: list[str] = []
        ctx = ScanContext(
            roots=roots,
            rules=active_rules,
            machine=machine or MachineConfig(),
            runner=active_runner,
            inuse=inuse,
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=run_env,
            warnings=warnings,
        )
        items = scan_all(ctx, providers=[GitProvider(real_mode=real_mode)])
        report = build_report(items, roots=ctx.roots, warnings=ctx.warnings)
        return items, report

    def test_ls_remote_allowlist_and_mutating_git_refused(self) -> None:
        self.assertTrue(
            is_allowed_argv(["git", "-C", "/tmp/repo", "ls-remote", "--quiet", "--heads", "origin"])
        )
        self.assertFalse(
            is_allowed_argv(["git", "ls-remote", "--upload-pack=evil", "origin"])
        )
        self.assertFalse(
            is_allowed_argv(["git", "-C", "/tmp/repo", "ls-remote", "-c", "a=b", "origin"])
        )

    def test_g1_unpushed_dirty_and_untracked_give_keep_with_state_in_reason(self) -> None:
        scan_root = self.work_dir / "g1-root"
        fake = fakegit.create_fake_repo(
            self.tmp / "repos",
            "repo-g1",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )

        # 1. Unpushed commit (older than 24h, clean tree, but commit not in remote)
        wt_unpushed = fake.add_worktree(
            self.work_dir / "wt-unpushed",
            new_branch="feat-unpushed",
        )
        fake.commit_file("feature.txt", "work\n", message="local commit", cwd=wt_unpushed)
        fake.set_age_hours(wt_unpushed, 48.0, now=self.now)

        # 2. Dirty tracked modification (merged branch, 48h old, modified tracked file)
        wt_dirty = fake.add_worktree(
            self.work_dir / "wt-dirty",
            new_branch="feat-dirty",
        )
        fake.commit_file("dirty.txt", "v1\n", message="dirty base", cwd=wt_dirty)
        fake.push("feat-dirty", cwd=wt_dirty)
        fake.merge_into_main_and_push("feat-dirty")
        (wt_dirty / "dirty.txt").write_text("v2 edited\n", encoding="utf-8")
        fake.set_age_hours(wt_dirty, 48.0, now=self.now)

        # 3. Untracked file (merged branch, 48h old, new untracked file)
        wt_untracked = fake.add_worktree(
            self.work_dir / "wt-untracked",
            new_branch="feat-untracked",
        )
        fake.commit_file("tracked.txt", "ok\n", message="tracked", cwd=wt_untracked)
        fake.push("feat-untracked", cwd=wt_untracked)
        fake.merge_into_main_and_push("feat-untracked")
        (wt_untracked / "draft.txt").write_text("untracked\n", encoding="utf-8")
        fake.set_age_hours(wt_untracked, 48.0, now=self.now)

        # 4. Pushed but unmerged branch
        wt_unmerged = fake.add_worktree(
            self.work_dir / "wt-unmerged",
            new_branch="feat-unmerged",
        )
        fake.commit_file("wip.txt", "wip\n", message="wip", cwd=wt_unmerged)
        fake.push("feat-unmerged", cwd=wt_unmerged)
        fake.set_age_hours(wt_unmerged, 48.0, now=self.now)

        items, _ = self._scan(roots=(scan_root, self.work_dir))
        wt_items = {it.path: it for it in items if it.kind == "worktree"}

        it_unpushed = wt_items[str(wt_unpushed)]
        self.assertEqual(it_unpushed.verdict, Verdict.KEEP)
        self.assertEqual(it_unpushed.cls, Cls.AUTHORED)
        self.assertTrue(it_unpushed.unpushed)
        self.assertFalse(it_unpushed.pushed)
        self.assertIn("unpushed", it_unpushed.reason)

        it_dirty = wt_items[str(wt_dirty)]
        self.assertEqual(it_dirty.verdict, Verdict.KEEP)
        self.assertEqual(it_dirty.cls, Cls.AUTHORED)
        self.assertTrue(it_dirty.dirty)
        self.assertFalse(it_dirty.clean)
        self.assertIn("dirty", it_dirty.reason)

        it_untracked = wt_items[str(wt_untracked)]
        self.assertEqual(it_untracked.verdict, Verdict.KEEP)
        self.assertEqual(it_untracked.cls, Cls.AUTHORED)
        self.assertTrue(it_untracked.dirty)
        self.assertIn("untracked", it_untracked.reason)

        it_unmerged = wt_items[str(wt_unmerged)]
        self.assertEqual(it_unmerged.verdict, Verdict.KEEP)
        self.assertEqual(it_unmerged.cls, Cls.AUTHORED)
        self.assertTrue(it_unmerged.pushed)
        self.assertFalse(it_unmerged.merged)
        self.assertIn("unmerged", it_unmerged.reason)

    def test_g2_ignored_authored_files_and_empty_ignored_folder(self) -> None:
        scan_root = self.work_dir / "g2-root"
        gitignore = fakegit.DEFAULT_GITIGNORE + "*.db\n"
        fake = fakegit.create_fake_repo(
            self.tmp / "repos",
            "repo-g2",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
            gitignore=gitignore,
        )

        # 1. Ignored .env -> keep (ignored authored files)
        wt_env = fake.add_worktree(self.work_dir / "wt-env", new_branch="feat-env")
        fake.commit_file("app.py", "print(1)\n", cwd=wt_env)
        fake.push("feat-env", cwd=wt_env)
        fake.merge_into_main_and_push("feat-env")
        (wt_env / ".env").write_text("APP_MODE=local\n", encoding="utf-8")
        fake.set_age_hours(wt_env, 48.0, now=self.now)

        # 2. Non-empty ignored data/ folder -> keep (ignored authored files)
        wt_data_full = fake.add_worktree(self.work_dir / "wt-data-full", new_branch="feat-data-full")
        fake.commit_file("app2.py", "print(2)\n", cwd=wt_data_full)
        fake.push("feat-data-full", cwd=wt_data_full)
        fake.merge_into_main_and_push("feat-data-full")
        (wt_data_full / "data" / "sub").mkdir(parents=True)
        (wt_data_full / "data" / "sub" / "records.json").write_text("[]\n", encoding="utf-8")
        fake.set_age_hours(wt_data_full, 48.0, now=self.now)

        # 3. Empty ignored data/ folder (including nested empty subdir) -> does NOT block
        wt_data_empty = fake.add_worktree(self.work_dir / "wt-data-empty", new_branch="feat-data-empty")
        fake.commit_file("app3.py", "print(3)\n", cwd=wt_data_empty)
        fake.push("feat-data-empty", cwd=wt_data_empty)
        fake.merge_into_main_and_push("feat-data-empty")
        (wt_data_empty / "data" / "nested-empty").mkdir(parents=True)
        fake.set_age_hours(wt_data_empty, 48.0, now=self.now)

        # 4. More than 3 ignored authored files -> first three paths in reason
        wt_many = fake.add_worktree(self.work_dir / "wt-many", new_branch="feat-many")
        fake.commit_file("app4.py", "print(4)\n", cwd=wt_many)
        fake.push("feat-many", cwd=wt_many)
        fake.merge_into_main_and_push("feat-many")
        for db_name in ("a.db", "b.db", "c.db", "d.db"):
            (wt_many / db_name).write_text("sqlite\n", encoding="utf-8")
        fake.set_age_hours(wt_many, 48.0, now=self.now)

        # 5. Ignored target/ without Cargo.toml blocks; target/ beside Cargo.toml does not
        wt_target_no_cargo = fake.add_worktree(
            self.work_dir / "wt-target-authored",
            new_branch="feat-target-authored",
        )
        fake.commit_file("note.txt", "hi\n", cwd=wt_target_no_cargo)
        fake.push("feat-target-authored", cwd=wt_target_no_cargo)
        fake.merge_into_main_and_push("feat-target-authored")
        (wt_target_no_cargo / "target").mkdir()
        (wt_target_no_cargo / "target" / "manual.txt").write_text("important\n", encoding="utf-8")
        fake.set_age_hours(wt_target_no_cargo, 48.0, now=self.now)

        wt_target_rust = fake.add_worktree(
            self.work_dir / "wt-target-rust",
            new_branch="feat-target-rust",
        )
        fake.commit_file("Cargo.toml", "[package]\nname='x'\n", cwd=wt_target_rust)
        fake.push("feat-target-rust", cwd=wt_target_rust)
        fake.merge_into_main_and_push("feat-target-rust")
        (wt_target_rust / "target" / "debug").mkdir(parents=True)
        (wt_target_rust / "target" / "debug" / "lib.rlib").write_text("bin\n", encoding="utf-8")
        fake.set_age_hours(wt_target_rust, 48.0, now=self.now)

        # 6. Custom regenerable rule from rules parameter unblocks custom ignored dir
        wt_custom_regen = fake.add_worktree(
            self.work_dir / "wt-custom-regen",
            new_branch="feat-custom-regen",
        )
        fake.commit_file("buildfile", "ok\n", cwd=wt_custom_regen)
        fake.push("feat-custom-regen", cwd=wt_custom_regen)
        fake.merge_into_main_and_push("feat-custom-regen")
        (wt_custom_regen / "data" / "cache.bin").parent.mkdir(parents=True)
        (wt_custom_regen / "data" / "cache.bin").write_text("x\n", encoding="utf-8")
        fake.set_age_hours(wt_custom_regen, 48.0, now=self.now)

        items, _ = self._scan(roots=(scan_root, self.work_dir))
        wt_items = {it.path: it for it in items if it.kind == "worktree"}

        it_env = wt_items[str(wt_env)]
        self.assertEqual(it_env.verdict, Verdict.KEEP)
        self.assertEqual(it_env.cls, Cls.AUTHORED)
        self.assertTrue(it_env.ignored_authored)
        self.assertTrue(it_env.verdict_label.startswith("keep (ignored authored files"))
        self.assertIn(".env", it_env.reason)

        it_data_full = wt_items[str(wt_data_full)]
        self.assertEqual(it_data_full.verdict, Verdict.KEEP)
        self.assertEqual(it_data_full.cls, Cls.AUTHORED)
        self.assertTrue(it_data_full.ignored_authored)
        self.assertIn("ignored authored files", it_data_full.reason)
        self.assertIn("data/", it_data_full.reason)

        it_data_empty = wt_items[str(wt_data_empty)]
        self.assertEqual(it_data_empty.verdict, Verdict.CANDIDATE)
        self.assertEqual(it_data_empty.cls, Cls.REGENERABLE)
        self.assertFalse(it_data_empty.ignored_authored)
        self.assertEqual(it_data_empty.ignored_blockers, ())

        it_many = wt_items[str(wt_many)]
        self.assertEqual(it_many.verdict, Verdict.KEEP)
        self.assertIn("a.db", it_many.reason)
        self.assertIn("b.db", it_many.reason)
        self.assertIn("c.db", it_many.reason)
        self.assertNotIn("d.db", it_many.reason)
        self.assertEqual(len(it_many.ignored_blockers), 4)

        it_no_cargo = wt_items[str(wt_target_no_cargo)]
        self.assertEqual(it_no_cargo.verdict, Verdict.KEEP)
        self.assertEqual(it_no_cargo.cls, Cls.AUTHORED)
        self.assertTrue(it_no_cargo.ignored_authored)

        it_rust = wt_items[str(wt_target_rust)]
        self.assertEqual(it_rust.verdict, Verdict.CANDIDATE)
        self.assertEqual(it_rust.cls, Cls.REGENERABLE)
        self.assertEqual(it_rust.trash_first, (str(wt_target_rust / "target"),))

        # Re-scan with a regenerable rule covering "data"
        custom_rules = load_rules_text(
            """
[[rule]]
id = "custom-data-cache"
provider = "fs"
find = { name = "data", type = "dir", kind = "caches" }
class = "regenerable"
prove = ["not_open", "not_symlink", "inside_root"]
min_age_days = 1
min_size_mb = 0
action = "delete"
rebuild = "make data"
"""
        ).rules
        items_custom, _ = self._scan(roots=(scan_root, self.work_dir), rules=custom_rules)
        wt_custom = {it.path: it for it in items_custom if it.kind == "worktree"}
        it_custom = wt_custom[str(wt_custom_regen)]
        self.assertEqual(it_custom.verdict, Verdict.CANDIDATE)
        self.assertEqual(it_custom.trash_first, (str(wt_custom_regen / "data"),))

    def test_g3_merged_pushed_clean_old_with_rebuildable_ignored_is_candidate_to_trash(
        self,
    ) -> None:
        scan_root = self.work_dir / "g3-root"
        fake = fakegit.create_fake_repo(
            self.tmp / "repos",
            "repo-g3",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )

        wt = fake.add_worktree(self.work_dir / "wt-clean", new_branch="feat-clean")
        fake.commit_file("index.js", "console.log(1);\n", cwd=wt)
        fake.push("feat-clean", cwd=wt)
        fake.merge_into_main_and_push("feat-clean")

        (wt / "node_modules" / "pkg").mkdir(parents=True)
        (wt / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
        (wt / ".venv" / "bin").mkdir(parents=True)
        (wt / ".venv" / "bin" / "python").write_text("#!/bin/sh\n", encoding="utf-8")
        fake.set_age_hours(wt, 30.0, now=self.now)

        items, report = self._scan(roots=(scan_root, self.work_dir))
        wt_items = [it for it in items if it.kind == "worktree" and it.path == str(wt)]
        self.assertEqual(len(wt_items), 1)
        item = wt_items[0]

        self.assertEqual(item.verdict, Verdict.CANDIDATE, item.verdict_label)
        self.assertEqual(item.cls, Cls.REGENERABLE)
        self.assertEqual(item.category, "worktrees")
        self.assertEqual(item.action.kind, "to Trash")
        self.assertNotEqual(item.action.kind, ActionKind.RMTREE)
        self.assertEqual(
            item.trash_first,
            (str(wt / ".venv"), str(wt / "node_modules")),
        )
        self.assertEqual(item.ignored_blockers, ())
        self.assertTrue(item.merged)
        self.assertTrue(item.pushed)
        self.assertTrue(item.clean)
        self.assertFalse(item.dirty)
        self.assertFalse(item.unpushed)
        self.assertFalse(item.ignored_authored)
        self.assertFalse(item.locked)
        self.assertFalse(item.in_use)
        self.assertFalse(item.recent)
        self.assertFalse(item.prunable)
        self.assertIn("to Trash", item.reason)
        self.assertIn("git worktree prune", item.reason)

        payload = json.loads(format_json(report))
        wt_payload = next(it for it in payload["items"] if it["path"] == str(wt))
        self.assertEqual(wt_payload["action"]["kind"], "to Trash")
        self.assertEqual(wt_payload["trash_first"], [str(wt / ".venv"), str(wt / "node_modules")])
        self.assertEqual(wt_payload["ignored_blockers"], [])
        self.assertIn("merged", wt_payload["flags"])
        self.assertIn("pushed", wt_payload["flags"])
        self.assertIn("clean", wt_payload["flags"])
        self.assertTrue(wt_payload["state_flags"]["merged"])
        self.assertTrue(wt_payload["state_flags"]["pushed"])
        self.assertTrue(wt_payload["state_flags"]["clean"])
        text_report = format_text(report)
        self.assertIn("worktrees", text_report)

    def test_g3_injectable_timeout_and_slow_runner_deterministic_candidate(self) -> None:
        scan_root = self.work_dir / "g3-det-root"
        fake = fakegit.create_fake_repo(
            self.tmp / "repos",
            "repo-g3-det",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )

        wt = fake.add_worktree(self.work_dir / "wt-det", new_branch="feat-det")
        fake.commit_file("index.js", "console.log(1);\n", cwd=wt)
        fake.push("feat-det", cwd=wt)
        fake.merge_into_main_and_push("feat-det")

        (wt / "node_modules" / "pkg").mkdir(parents=True)
        (wt / "node_modules" / "pkg" / "index.js").write_text(
            "module.exports = 1;\n", encoding="utf-8"
        )
        (wt / ".venv" / "bin").mkdir(parents=True)
        (wt / ".venv" / "bin" / "python").write_text("#!/bin/sh\n", encoding="utf-8")
        fake.set_age_hours(wt, 30.0, now=self.now)

        slow_env = {**self.env, "FAKE_LSOF_SLEEP": "0.3", "FAKE_DU_SLEEP": "0.3"}

        # 1. Short timeout reproduces the flake as keep (unsure: ... timed out ...)
        items_timeout, _ = self._scan(
            roots=(scan_root, self.work_dir),
            env=slow_env,
            timeout=0.05,
        )
        wt_timeout = next(
            (it for it in items_timeout if it.kind == "worktree" and it.path == str(wt)),
            next(it for it in items_timeout if it.kind == "worktree"),
        )
        self.assertEqual(wt_timeout.verdict, Verdict.KEEP)
        self.assertTrue(wt_timeout.reason.startswith("unsure: "), wt_timeout.reason)
        self.assertIn("timed out", wt_timeout.reason)

        # 2. Slow-but-successful runner with generous custom timeout still yields CANDIDATE
        recorded: dict[tuple[str, ...], RunResult] = {}

        class SlowRecordingRunner(Runner):
            def __init__(self) -> None:
                super().__init__(timeout=45.0, env=slow_env)
                self.timeouts: list[float] = []

            def run(self, argv, *, timeout=None, cwd=None):
                effective_timeout = self.timeout if timeout is None else timeout
                self.timeouts.append(effective_timeout)
                time.sleep(0.02)
                res = super().run(argv, timeout=timeout, cwd=cwd)
                recorded[tuple(argv)] = res
                return res

        slow_runner = SlowRecordingRunner()
        items_slow, _ = self._scan(
            roots=(scan_root, self.work_dir),
            env=slow_env,
            runner=slow_runner,
        )
        self.assertTrue(slow_runner.timeouts)
        self.assertTrue(all(t == 45.0 for t in slow_runner.timeouts))
        wt_slow = next(it for it in items_slow if it.kind == "worktree" and it.path == str(wt))
        self.assertEqual(wt_slow.verdict, Verdict.CANDIDATE, wt_slow.verdict_label)
        self.assertEqual(wt_slow.cls, Cls.REGENERABLE)
        self.assertEqual(wt_slow.action.kind, "to Trash")
        self.assertEqual(
            wt_slow.trash_first,
            (str(wt / ".venv"), str(wt / "node_modules")),
        )

        # 3. Injected deterministic fake runner yields identical CANDIDATE payloads across runs
        test_case = self

        class CannedRunner(Runner):
            def __init__(self) -> None:
                super().__init__(timeout=45.0, env=slow_env)

            def run(self, argv, *, timeout=None, cwd=None):
                test_case.assertTrue(is_allowed_argv(argv))
                key = tuple(argv)
                test_case.assertIn(key, recorded)
                return recorded[key]

        expected_dict = wt_slow.to_dict()
        for _ in range(5):
            items_canned, _ = self._scan(
                roots=(scan_root, self.work_dir),
                env=slow_env,
                runner=CannedRunner(),
            )
            wt_canned = next(
                it for it in items_canned if it.kind == "worktree" and it.path == str(wt)
            )
            self.assertEqual(wt_canned.verdict, Verdict.CANDIDATE, wt_canned.verdict_label)
            self.assertEqual(wt_canned.action.kind, "to Trash")
            self.assertEqual(wt_canned.to_dict(), expected_dict)

    def test_g4_scan_preserves_index_mtime_and_every_file_mtime(self) -> None:
        scan_root = self.work_dir / "g4-root"
        fake = fakegit.create_fake_repo(
            self.tmp / "repos",
            "repo-g4",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )
        wt = fake.add_worktree(self.work_dir / "wt-g4", new_branch="feat-g4")
        fake.commit_file("lib.py", "x = 1\n", cwd=wt)
        fake.push("feat-g4", cwd=wt)
        fake.merge_into_main_and_push("feat-g4")
        (wt / "node_modules" / "a").mkdir(parents=True)
        (wt / "node_modules" / "a" / "b.js").write_text("1", encoding="utf-8")

        fake.set_age_hours(fake.repo, 48.0, now=self.now)
        fake.set_age_hours(wt, 48.0, now=self.now)
        fake.set_age_hours(fake.origin, 48.0, now=self.now)

        before_root = helpers.snapshot_tree(self.work_dir)
        before_origin = helpers.snapshot_tree(fake.origin)
        main_index_before = os.lstat(fake.repo / ".git" / "index").st_mtime_ns
        wt_meta_indices = list((fake.repo / ".git" / "worktrees").glob("*/index"))
        self.assertTrue(wt_meta_indices)
        wt_indices_before = {p: os.lstat(p).st_mtime_ns for p in wt_meta_indices}

        # Scan in both offline mode and real_mode (ls-remote)
        self._scan(roots=(scan_root, self.work_dir), real_mode=False)
        self._scan(roots=(scan_root, self.work_dir), real_mode=True)

        after_root = helpers.snapshot_tree(self.work_dir)
        after_origin = helpers.snapshot_tree(fake.origin)
        self.assertEqual(before_root, after_root)
        self.assertEqual(before_origin, after_origin)
        self.assertEqual(
            main_index_before,
            os.lstat(fake.repo / ".git" / "index").st_mtime_ns,
        )
        for idx_path, mtime_ns in wt_indices_before.items():
            self.assertEqual(mtime_ns, os.lstat(idx_path).st_mtime_ns)

    def test_g5_failed_fetch_real_mode_and_missing_remote_head_give_keep_unsure(self) -> None:
        # 1. Failed fetch in real_mode (broken remote URL)
        root_fail = self.work_dir / "g5-fail"
        fake_fail = fakegit.create_fake_repo(
            self.tmp / "repos-fail",
            "repo-fail",
            home=self.home,
            base_env=self.env,
            repo_parent=root_fail,
        )
        wt_fail = fake_fail.add_worktree(root_fail / "wt-fail", new_branch="feat-fail")
        fake_fail.commit_file("a.txt", "1\n", cwd=wt_fail)
        fake_fail.push("feat-fail", cwd=wt_fail)
        fake_fail.merge_into_main_and_push("feat-fail")
        fake_fail.set_age_hours(wt_fail, 48.0, now=self.now)
        fake_fail.break_remote_url()

        items_fail, _ = self._scan(roots=(root_fail,), real_mode=True)
        wt_fail_item = next(
            it for it in items_fail if it.kind == "worktree" and it.path == str(wt_fail)
        )
        self.assertEqual(wt_fail_item.verdict, Verdict.KEEP)
        self.assertTrue(wt_fail_item.reason.startswith("unsure: "))
        self.assertTrue(wt_fail_item.verdict_label.startswith("keep (unsure: "))

        # 2. Missing remote HEAD (refs/remotes/origin/HEAD absent)
        root_no_head = self.work_dir / "g5-no-head"
        fake_no_head = fakegit.create_fake_repo(
            self.tmp / "repos-no-head",
            "repo-no-head",
            home=self.home,
            base_env=self.env,
            repo_parent=root_no_head,
            set_remote_head=False,
        )
        wt_no_head = fake_no_head.add_worktree(
            root_no_head / "wt-no-head",
            new_branch="feat-no-head",
            start_point="origin/main",
        )
        fake_no_head.commit_file("b.txt", "2\n", cwd=wt_no_head)
        fake_no_head.push("feat-no-head", cwd=wt_no_head)
        fake_no_head.merge_into_main_and_push("feat-no-head")
        fake_no_head.set_age_hours(wt_no_head, 48.0, now=self.now)

        items_no_head, _ = self._scan(roots=(root_no_head,), real_mode=False)
        wt_no_head_item = next(
            it for it in items_no_head if it.kind == "worktree" and it.path == str(wt_no_head)
        )
        self.assertEqual(wt_no_head_item.verdict, Verdict.KEEP)
        self.assertTrue(wt_no_head_item.reason.startswith("unsure: "))
        self.assertIn("remote HEAD", wt_no_head_item.reason)
        self.assertTrue(wt_no_head_item.verdict_label.startswith("keep (unsure: "))

    def test_g6_branches_reported_only_never_candidates(self) -> None:
        scan_root = self.work_dir / "g6-root"
        fake = fakegit.create_fake_repo(
            self.tmp / "repos",
            "repo-g6",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )
        fake.create_branch("merged-branch", "origin/main")
        wt_unmerged = fake.add_worktree(self.work_dir / "wt-b1", new_branch="pushed-unmerged")
        fake.commit_file("x.txt", "x\n", cwd=wt_unmerged)
        fake.push("pushed-unmerged", cwd=wt_unmerged)

        wt_local = fake.add_worktree(self.work_dir / "wt-b2", new_branch="local-only")
        fake.commit_file("y.txt", "y\n", cwd=wt_local)

        items, _ = self._scan(roots=(scan_root, self.work_dir))
        branch_items = [it for it in items if it.kind == "branch"]
        branch_names = {it.branch for it in branch_items}
        self.assertEqual(
            branch_names,
            {"main", "merged-branch", "pushed-unmerged", "local-only"},
        )
        for br_item in branch_items:
            self.assertEqual(br_item.verdict, Verdict.KEEP)
            self.assertEqual(br_item.action.kind, ActionKind.REPORT)
            self.assertEqual(br_item.category, "worktrees")
            self.assertEqual(br_item.size_bytes, 0)

    def test_g7_locked_in_use_recent_give_keep_and_main_worktree_never_listed(self) -> None:
        scan_root = self.work_dir / "g7-root"
        fake = fakegit.create_fake_repo(
            self.tmp / "repos",
            "repo-g7",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )

        # 1. Locked worktree
        wt_locked = fake.add_worktree(self.work_dir / "wt-locked", new_branch="feat-locked")
        fake.commit_file("l.txt", "1\n", cwd=wt_locked)
        fake.push("feat-locked", cwd=wt_locked)
        fake.merge_into_main_and_push("feat-locked")
        fake.lock_worktree(wt_locked, reason="manual lock")
        fake.set_age_hours(wt_locked, 48.0, now=self.now)

        # 2. In-use worktree (open handle via fake lsof)
        wt_inuse = fake.add_worktree(self.work_dir / "wt-inuse", new_branch="feat-inuse")
        open_target = wt_inuse / "open-file.txt"
        fake.commit_file("open-file.txt", "held\n", cwd=wt_inuse)
        fake.push("feat-inuse", cwd=wt_inuse)
        fake.merge_into_main_and_push("feat-inuse")
        fake.set_age_hours(wt_inuse, 48.0, now=self.now)

        # 3. Recent worktree (< 24h)
        wt_recent = fake.add_worktree(self.work_dir / "wt-recent", new_branch="feat-recent")
        fake.commit_file("r.txt", "recent\n", cwd=wt_recent)
        fake.push("feat-recent", cwd=wt_recent)
        fake.merge_into_main_and_push("feat-recent")
        fake.set_age_hours(wt_recent, 2.0, now=self.now)

        # 4. Prunable worktree entry pointing to non-existent directory
        missing_wt = self.work_dir / "wt-gone"
        fake.add_prunable_entry("gone-wt", missing_wt)

        open_list = self.tmp / "lsof-open.txt"
        open_list.write_text(f"{open_target}\n", encoding="utf-8")
        items, _ = self._scan(
            roots=(scan_root, self.work_dir),
            env={**self.env, "FAKE_LSOF_OPEN_FILE": str(open_list)},
        )
        wt_items = {it.path: it for it in items if it.kind == "worktree"}

        # Main worktree must NEVER be listed
        self.assertNotIn(str(fake.repo), wt_items)

        it_locked = wt_items[str(wt_locked)]
        self.assertEqual(it_locked.verdict, Verdict.KEEP)
        self.assertTrue(it_locked.locked)
        self.assertIn("locked", it_locked.reason)

        it_inuse = wt_items[str(wt_inuse)]
        self.assertEqual(it_inuse.verdict, Verdict.KEEP)
        self.assertTrue(it_inuse.in_use)
        self.assertIn("in-use", it_inuse.reason)

        it_recent = wt_items[str(wt_recent)]
        self.assertEqual(it_recent.verdict, Verdict.KEEP)
        self.assertTrue(it_recent.recent)
        self.assertIn("recent", it_recent.reason)

        it_prunable = wt_items[str(missing_wt)]
        self.assertEqual(it_prunable.verdict, Verdict.KEEP)
        self.assertTrue(it_prunable.prunable)
        self.assertIn("prunable", it_prunable.reason)

    def test_g8_protected_prefix_in_machine_file_skips_repository(self) -> None:
        scan_root = self.work_dir / "g8-root"
        vip_repo = fakegit.create_fake_repo(
            self.tmp / "repos",
            "vip-secrets",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )
        vip_wt = vip_repo.add_worktree(scan_root / "sibling-vip-wt", new_branch="feat-vip")
        vip_repo.commit_file("v.txt", "1\n", cwd=vip_wt)
        vip_repo.push("feat-vip", cwd=vip_wt)
        vip_repo.merge_into_main_and_push("feat-vip")
        vip_repo.set_age_hours(vip_wt, 48.0, now=self.now)

        pub_repo = fakegit.create_fake_repo(
            self.tmp / "repos",
            "public-app",
            home=self.home,
            base_env=self.env,
            repo_parent=scan_root,
        )
        pub_wt = pub_repo.add_worktree(scan_root / "sibling-pub-wt", new_branch="feat-pub")
        pub_repo.commit_file("p.txt", "1\n", cwd=pub_wt)
        pub_repo.push("feat-pub", cwd=pub_wt)
        pub_repo.merge_into_main_and_push("feat-pub")
        pub_repo.set_age_hours(pub_wt, 48.0, now=self.now)

        # Case 1: path prefix glob in machine.toml (`.../vip-*`)
        machine_glob = self.config_dir / "machine-glob.toml"
        machine_glob.write_text(
            f'protected = ["{scan_root}/vip-*"]\n',
            encoding="utf-8",
        )
        cfg_glob = load_machine_config(machine_glob, home=self.home)
        items_glob, _ = self._scan(roots=(scan_root,), machine=cfg_glob)
        repos_glob = {it.repo for it in items_glob}
        self.assertNotIn(str(vip_repo.repo), repos_glob)
        self.assertNotIn(str(vip_wt), {it.path for it in items_glob})
        self.assertIn(str(pub_repo.repo), repos_glob)
        self.assertIn(str(pub_wt), {it.path for it in items_glob})

        # Case 2: bare name prefix in machine.toml (`vip-`)
        machine_prefix = self.config_dir / "machine-prefix.toml"
        machine_prefix.write_text(
            'protected = ["vip-"]\n',
            encoding="utf-8",
        )
        cfg_prefix = load_machine_config(machine_prefix, home=self.home)
        items_prefix, _ = self._scan(roots=(scan_root,), machine=cfg_prefix)
        repos_prefix = {it.repo for it in items_prefix}
        self.assertNotIn(str(vip_repo.repo), repos_prefix)
        self.assertNotIn(str(vip_wt), {it.path for it in items_prefix})
        self.assertIn(str(pub_repo.repo), repos_prefix)
        self.assertIn(str(pub_wt), {it.path for it in items_prefix})

    def test_folder_whose_worktree_list_failed_is_sized_and_stays_unsure(self) -> None:
        scan_root = self.work_dir / "orphans"
        orphan = scan_root / "lost-wt"
        self.write_sized_file(orphan / "src" / "data.bin", 300 * 1024, age_days=40)
        (orphan / ".git").write_text("gitdir: /nonexistent/worktrees/lost-wt\n", encoding="utf-8")

        class FailingGitRunner(Runner):
            def run(self, argv, *, timeout=None, cwd=None):
                if argv[0] != "git":
                    return super().run(argv, timeout=timeout, cwd=cwd)
                return RunResult(
                    argv=tuple(argv),
                    returncode=128,
                    stdout="",
                    stderr="",
                    ok=False,
                    unsure=True,
                    reason="git exited with status 128",
                )

        items, _ = self._scan(
            roots=(scan_root,), runner=FailingGitRunner(timeout=30.0, env=self.env)
        )
        self.assertEqual([it.path for it in items], [str(orphan)])
        self.assertGreaterEqual(items[0].size_bytes, 300 * 1024)
        self.assertEqual(items[0].verdict, Verdict.KEEP)
        self.assertEqual(items[0].cls, Cls.UNKNOWN)
        self.assertEqual(items[0].action.kind, ActionKind.REPORT)
        self.assertEqual(items[0].reason, "unsure: git exited with status 128")

        # A failed measurement is named instead of showing a plain zero.
        no_du = FailingGitRunner(timeout=30.0, env={**self.env, "FAKE_DU_EXIT": "1"})
        items_no_du, _ = self._scan(roots=(scan_root,), runner=no_du)
        self.assertEqual(items_no_du[0].size_bytes, 0)
        self.assertEqual(items_no_du[0].verdict, Verdict.KEEP)
        self.assertIn("size unknown: du exited with status 1", items_no_du[0].reason)

        # A main repository can hold worktrees that are items of their own: it is not sized.
        main_root = self.work_dir / "mains"
        main_repo = main_root / "repo"
        self.write_sized_file(main_repo / "src" / "data.bin", 300 * 1024, age_days=40)
        (main_repo / ".git").mkdir()
        items_main, _ = self._scan(
            roots=(main_root,), runner=FailingGitRunner(timeout=30.0, env=self.env)
        )
        self.assertEqual([(it.path, it.size_bytes) for it in items_main], [(str(main_repo), 0)])

    def test_g9_static_no_delete_move_unlink_or_mutating_git_calls(self) -> None:
        slice_files = (
            REPO_ROOT / "src" / "sweepsmith" / "gitstate.py",
            REPO_ROOT / "src" / "sweepsmith" / "providers" / "git.py",
            REPO_ROOT / "tests" / "fakegit.py",
            REPO_ROOT / "tests" / "test_git_provider.py",
        )
        src_only = slice_files[:2]
        forbidden_calls = {
            ("os", "remove"),
            ("os", "unlink"),
            ("os", "rmdir"),
            ("os", "rename"),
            ("os", "replace"),
            ("shutil", "rmtree"),
            ("shutil", "move"),
        }
        forbidden_methods = frozenset({"unlink", "rmdir", "rename"})
        mutating_git_pairs = {
            ("worktree", "remove"),
            ("worktree", "prune"),
            ("branch", "-d"),
            ("branch", "-D"),
            ("branch", "--delete"),
        }
        mutating_git_single = frozenset({"clean"})

        for path in slice_files:
            self.assertTrue(path.exists(), f"missing owned file: {path}")
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if path in src_only:
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotEqual(
                                alias.name,
                                "subprocess",
                                f"subprocess import forbidden in {path}",
                            )
                    elif isinstance(node, ast.ImportFrom):
                        self.assertNotEqual(
                            node.module,
                            "subprocess",
                            f"subprocess import forbidden in {path}",
                        )
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    pair = (node.value.id, node.attr)
                    self.assertNotIn(pair, forbidden_calls, f"forbidden {pair} in {path}")
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    self.assertNotIn(
                        node.func.attr,
                        forbidden_methods,
                        f"forbidden method .{node.func.attr}() in {path}",
                    )
                    if (
                        node.func.attr == "replace"
                        and len(node.args) == 1
                        and not node.keywords
                        and isinstance(node.args[0], ast.Name)
                    ):
                        self.fail(f"forbidden Path.replace() in {path}")
                if path != REPO_ROOT / "tests" / "test_git_provider.py":
                    if isinstance(node, (ast.List, ast.Tuple)):
                        str_elts = [
                            elt.value
                            for elt in node.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        ]
                        for a, b in itertools.pairwise(str_elts):
                            self.assertNotIn(
                                (a, b),
                                mutating_git_pairs,
                                f"mutating git args {(a, b)} in {path}",
                            )
                    if isinstance(node, ast.Call):
                        str_args = [
                            arg.value
                            for arg in node.args
                            if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                        ]
                        for tok in str_args:
                            self.assertNotIn(
                                tok,
                                mutating_git_single,
                                f"mutating git arg {tok!r} in {path}",
                            )
                        for a, b in itertools.pairwise(str_args):
                            self.assertNotIn(
                                (a, b),
                                mutating_git_pairs,
                                f"mutating git args {(a, b)} in {path}",
                            )


if __name__ == "__main__":
    unittest.main()
