"""Which folders may be moved as a whole: in-use scope, and proof that no work is lost."""

from __future__ import annotations

import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

try:
    import fakegit
    import fakeproc
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakegit, fakeproc, helpers

from sweepsmith import inuse as inuse_module
from sweepsmith.config import MachineConfig, load_machine_config
from sweepsmith.engine import scan_all
from sweepsmith.exclude import parse_exclude_lines
from sweepsmith.inuse import LSOF_CWD_ARGV, InUseChecker
from sweepsmith.model import Item, ScanContext, Verdict
from sweepsmith.providers.fs import FsProvider
from sweepsmith.providers.git import GitProvider
from sweepsmith.rules import load_default_rules, resolve_rules
from sweepsmith.run import Runner, RunResult

OLD_DAYS = 30.0


def _ok(argv, text: str) -> RunResult:
    return RunResult(tuple(argv), 0, text, "", ok=True, unsure=False)


class ProcRunner(Runner):
    """Answers `ps` and `lsof` from memory; every other command really runs."""

    def __init__(self, env: dict[str, str] | None = None) -> None:
        super().__init__(timeout=30.0, env=env)
        self.cwds: dict[int, str] = {}
        self.commands: dict[int, str] = {}
        self.open_files: dict[int, list[str]] = {}
        self.snapshots = 0
        self.on_snapshot = lambda number: None

    def run(self, argv, *, timeout=None, cwd=None):
        name = Path(argv[0]).name
        if name == "ps":
            return _ok(argv, "".join(f"{p} {c}\n" for p, c in self.commands.items()))
        if name == "lsof" and tuple(argv) == LSOF_CWD_ARGV:
            return _ok(argv, "".join(f"p{p}\nn{c}\n" for p, c in self.cwds.items()))
        if name == "lsof":
            self.snapshots += 1
            self.on_snapshot(self.snapshots)
            rows = [f"p{p}\n" + "".join(f"n{f}\n" for f in fs) for p, fs in self.open_files.items()]
            return _ok(argv, "".join(rows))
        return super().run(argv, timeout=timeout, cwd=cwd)


class TestInUseScope(unittest.TestCase):
    """`check(path, scope=...)` decides how far above a folder a process still counts."""

    def setUp(self) -> None:
        self.runner = ProcRunner()

    def _checker(self, roots=()) -> InUseChecker:
        return InUseChecker(self.runner, home=Path("/h"), roots=roots, self_pid=1)

    def test_process_standing_in_the_parent_does_not_use_the_children(self) -> None:
        self.runner.cwds = {50: "/data/factory", 51: "/data"}
        self.runner.commands = {52: "worker --state /data/factory"}
        checker = self._checker(roots=(Path("/data/factory/runs"),))
        run = "/data/factory/runs/a"
        self.assertFalse(checker.check(run, scope=run).in_use)
        # Without a scope the old, wider answer stays.
        self.assertTrue(checker.check(run).in_use)

    def test_process_standing_in_the_folder_or_deeper_uses_it(self) -> None:
        for cwd in ("/data/runs/a", "/data/runs/a/src/deep"):
            self.runner.cwds = {50: cwd}
            status = self._checker().check("/data/runs/a", scope="/data/runs/a")
            self.assertTrue(status.in_use, cwd)
            self.assertEqual(status.reason, "used by running process 50 (cwd)")

    def test_sibling_with_the_same_beginning_is_not_confused(self) -> None:
        self.runner.cwds = {50: "/data/runs/a-second"}
        self.runner.commands = {51: "cat /data/runs/a2/x"}
        self.assertFalse(self._checker().check("/data/runs/a", scope="/data/runs/a").in_use)

    def test_project_scope_counts_the_project_and_nothing_above_it(self) -> None:
        deps = "/data/app/node_modules"
        for cwd, expected in (("/data/app", True), ("/data", False), ("/data/app/web", False)):
            self.runner.cwds = {50: cwd}
            self.assertEqual(self._checker().check(deps, scope="/data/app").in_use, expected, cwd)

    def test_scope_that_is_not_above_the_target_limits_nothing(self) -> None:
        self.runner.cwds = {50: "/data"}
        self.assertTrue(self._checker().check("/data/runs/a", scope="/elsewhere").in_use)

    def test_command_line_that_names_the_folder_relative_to_its_cwd(self) -> None:
        self.runner.cwds = {50: "/data/factory", 51: "/data/factory"}
        self.runner.commands = {50: "python3 job.py runs/a", 51: "job --dir=./runs/b/out"}
        checker = self._checker()
        for name, expected in (("a", True), ("b", True), ("c", False)):
            run = f"/data/factory/runs/{name}"
            self.assertEqual(checker.check(run, scope=run).in_use, expected, name)

    def test_command_line_with_spaces_quotes_and_separators(self) -> None:
        self.runner.commands = {
            50: "sh -c cd /data/runs/a; ./go",
            51: "cat /data/runs/two words/log.txt",
            52: "tool --dirs=/data/x,/data/runs/c,/data/y",
        }
        checker = self._checker()
        for name, expected in (("a", True), ("two words", True), ("c", True), ("d", False)):
            run = f"/data/runs/{name}"
            self.assertEqual(checker.check(run, scope=run).in_use, expected, name)

    def test_non_ascii_names_escaped_by_lsof_still_match(self) -> None:
        run = "/data/runs/g\u00f6rev-\u015f"
        escaped = "/data/runs/g\\xc3\\xb6rev-\\xc5\\x9f"
        self.runner.open_files = {50: [escaped + "/log.txt"]}
        self.assertTrue(self._checker().check(run, scope=run).in_use)
        self.runner.open_files = {}
        self.runner.cwds = {50: escaped}
        self.assertTrue(self._checker().check(run, scope=run).in_use)
        self.assertTrue(self._checker().check_cwd(run).in_use)

    def test_name_that_lsof_writes_in_its_own_form_is_unsure(self) -> None:
        for name in ("back\\slash", "tab\tname", "line\nbreak", "bell\x07", "c1\x85", "l\u2028s", "b\udcff"):
            run = f"/data/runs/{name}"
            self.assertTrue(self._checker().check(run, scope=run).unsure, repr(name))

    def test_non_ascii_name_that_ps_replaces_still_matches(self) -> None:
        run = "/data/runs/g\u00f6rev-\u015f"
        for shown, expected in (("g?rev-?", True), ("g\\M-C\\M-6rev-\\M-E\\M^_", True), ("g/rev", False)):
            self.runner.commands = {50: f"cat /data/runs/{shown}/log.txt"}
            self.assertEqual(self._checker().check(run, scope=run).in_use, expected, shown)

    def test_one_name_in_two_unicode_forms_on_macos(self) -> None:
        for name, shown in (
            ("go\u0308rev", "g\u00f6rev"),
            ("g\u00f6rev", "go\u0308rev"),
            ("g\u00f6rev", "go\\M-L\\M^Hrev"),
            ("\u0130\u015f", "\\M-D\\M-0\\M-E\\M^_"),
            ("\u0130\u015f", "??"),
        ):
            run = f"/data/runs/{name}"
            self.runner.commands = {50: f"cat /data/runs/{shown}/log.txt"}
            with mock.patch.object(inuse_module.sys, "platform", "darwin"):
                self.assertTrue(self._checker().check(run, scope=run).in_use, ascii((name, shown)))

    def test_case_differences_count_as_the_same_folder_on_macos(self) -> None:
        self.runner.open_files = {50: ["/Data/Runs/A/log.txt"]}
        run = "/data/runs/a"
        for platform, expected in (("linux", False), ("darwin", True)):
            with mock.patch.object(inuse_module.sys, "platform", platform):
                self.assertEqual(self._checker().check(run, scope=run).in_use, expected, platform)

    def test_unsure_stays_unsure_with_a_scope(self) -> None:
        class Broken(ProcRunner):
            def run(self, argv, *, timeout=None, cwd=None):
                return RunResult(tuple(argv), 1, "", "", ok=False, unsure=True, reason="lsof failed")

        status = InUseChecker(Broken(), home=Path("/h")).check("/data/a", scope="/data/a")
        self.assertTrue(status.unsure)


class WholeFolderCase(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.factory = self.work_dir / "factory"
        self.runs = self.factory / "runs"
        self.runs.mkdir(parents=True)
        self.runner = ProcRunner(env=self.env)

    def scan(
        self,
        *,
        root: Path | None = None,
        machine: MachineConfig | None = None,
        providers=None,
        rules=None,
        exclude=None,
    ) -> dict[str, Item]:
        roots = (root or self.factory,)
        ctx = ScanContext(
            roots=roots,
            rules=rules if rules is not None else resolve_rules("agent-factory").rules,
            machine=machine or MachineConfig(factory_artifact_roots=(self.runs,)),
            runner=self.runner,
            inuse=InUseChecker(self.runner, home=self.home, roots=roots),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
            exclude=exclude,
        )
        items = scan_all(ctx, providers=providers or [FsProvider(), GitProvider()])
        self.warnings = ctx.warnings
        return {f"{it.provider}:{it.path}": it for it in items}

    def run_folder(self, name: str, *, age_days: float = OLD_DAYS) -> Path:
        folder = self.runs / name
        self.write_sized_file(folder / "out.txt", 100, age_days=age_days)
        self.set_tree_age(folder, age_days)
        return folder

    def assertCandidate(self, items: dict[str, Item], path: Path, provider: str = "fs") -> None:
        item = items[f"{provider}:{path}"]
        self.assertEqual(item.verdict, Verdict.CANDIDATE, item.reason)

    def assertKept(
        self, items: dict[str, Item], path: Path, reason: str, provider: str = "fs"
    ) -> None:
        item = items[f"{provider}:{path}"]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertIn(reason, item.reason)


class TestRunFolders(WholeFolderCase):
    def test_worker_in_the_shared_parent_does_not_hold_every_run(self) -> None:
        idle, busy = self.run_folder("idle"), self.run_folder("busy")
        (busy / "sub").mkdir()
        self.set_tree_age(busy, OLD_DAYS)
        self.runner.cwds = {
            50: str(self.runs),
            51: str(self.factory),
            52: str(self.work_dir),
            53: str(busy / "sub"),
        }
        self.runner.commands = {54: f"watcher {self.factory}"}
        items = self.scan()
        self.assertCandidate(items, idle)
        self.assertKept(items, busy, "used by running process 53 (cwd)")

    def test_open_file_deep_inside_keeps_the_run(self) -> None:
        run = self.run_folder("run")
        self.runner.open_files = {50: [str(run / "a" / "b" / "open.db")]}
        self.assertKept(self.scan(), run, "in use")

    def test_open_file_reported_by_its_real_path(self) -> None:
        run = self.run_folder("run")
        alias = self.tmp / "alias"
        alias.symlink_to(self.work_dir)
        self.runner.open_files = {50: [os.path.realpath(run / "out.txt")]}
        aliased = alias / "factory" / "runs"
        items = self.scan(
            root=alias / "factory", machine=MachineConfig(factory_artifact_roots=(aliased,))
        )
        self.assertKept(items, aliased / "run", "in use")

    def test_process_that_starts_while_the_scan_runs_keeps_the_run(self) -> None:
        run, other = self.run_folder("run"), self.run_folder("other")

        def later(number: int) -> None:
            if number == 2:
                self.runner.cwds = {60: str(run)}

        self.runner.on_snapshot = later
        items = self.scan()
        self.assertEqual(self.runner.snapshots, 2)
        self.assertKept(items, run, "in use: used by running process 60 (cwd)")
        self.assertCandidate(items, other)

    def test_file_written_after_the_look_inside_keeps_the_run(self) -> None:
        run = self.run_folder("late")

        def write_late(number: int) -> None:
            if number == 2:
                (run / "new-work.txt").write_text("mine\n", encoding="utf-8")
                os.utime(run / "new-work.txt", (self.now + 60, self.now + 60))

        self.runner.on_snapshot = write_late
        self.assertKept(self.scan(), run, "changed while the scan ran")

    def test_change_deep_inside_counts_as_the_age(self) -> None:
        run = self.run_folder("run")
        self.write_sized_file(run / "a" / "b" / "new.txt", 10, age_days=2)
        self.set_mtime_age(run / "a" / "b", OLD_DAYS)
        self.set_mtime_age(run / "a", OLD_DAYS)
        self.set_mtime_age(run, OLD_DAYS)
        self.assertKept(self.scan(), run, "recent inside (2.0d < 14d)")

    def test_folder_that_holds_a_configured_root_is_kept(self) -> None:
        outer = self.run_folder("outer")
        (outer / "worktrees").mkdir()
        self.set_tree_age(outer, OLD_DAYS)
        plain = MachineConfig(factory_artifact_roots=(self.runs,))
        self.assertCandidate(self.scan(machine=plain), outer)
        for field in ("factory_artifact_roots", "worktree_roots", "protected"):
            values = {"factory_artifact_roots": (self.runs,)}
            values[field] = (*values.get(field, ()), outer / "worktrees")
            items = self.scan(machine=MachineConfig(**values))
            self.assertKept(items, outer, "configured root or a protected path")

    def test_folder_that_holds_an_excluded_path_is_kept(self) -> None:
        run = self.run_folder("run")
        self.write_sized_file(run / "home" / "chats" / "one.txt", 10, age_days=OLD_DAYS)
        self.set_tree_age(run, OLD_DAYS)
        for line in (str(run / "home" / "chats"), "chats", "cha*", str(run / "home" / "ch") + "*"):
            exclude = parse_exclude_lines([line], home=self.home)
            self.assertKept(self.scan(exclude=exclude), run, "holds an excluded path")
        self.assertCandidate(self.scan(), run)

    def test_unreadable_inside_is_unsure(self) -> None:
        run = self.run_folder("run")
        real = os.scandir

        def deny(path="."):
            if os.fspath(path) == str(run):
                raise PermissionError(13, "denied")
            return real(path)

        with mock.patch("sweepsmith.wholefolder.os.scandir", deny):
            self.assertKept(self.scan(providers=[FsProvider()]), run, "unsure: cannot look inside")

    def test_too_many_entries_is_unsure(self) -> None:
        run = self.run_folder("run")
        with mock.patch("sweepsmith.wholefolder.MAX_WALK_ENTRIES", 0):
            self.assertKept(self.scan(), run, "unsure: more than 0 entries")


class TestUnfinishedWork(WholeFolderCase):
    """A folder that holds a repository is a candidate only when all of its work has landed."""

    def setUp(self) -> None:
        super().setUp()
        self.fake = fakegit.create_fake_repo(
            self.tmp / "repos", "sample", home=self.home, base_env=self.env
        )

    def git(self, *args: str, cwd: Path) -> str:
        return self.fake.git(*args, cwd=cwd).stdout

    def clone(self, name: str, *extra: str, source: Path | None = None) -> Path:
        run = self.runs / name
        run.mkdir()
        copy = run / "work" / "copy"
        self.git("clone", "-q", *extra, str(source or self.fake.origin), str(copy), cwd=run)
        return copy

    def scan_run(self, copy: Path) -> tuple[dict[str, Item], Path]:
        run = copy
        while run.parent != self.runs:
            run = run.parent
        self.fake.set_age_hours(run, OLD_DAYS * 24, now=self.now)
        return self.scan(), run

    def test_landed_clean_clone_is_a_candidate(self) -> None:
        items, run = self.scan_run(self.clone("landed"))
        self.assertCandidate(items, run)

    def test_rebuildable_ignored_files_do_not_hold_it(self) -> None:
        copy = self.clone("rebuildable")
        self.write_sized_file(copy / "node_modules" / "x" / "i.js", 10)
        items, run = self.scan_run(copy)
        self.assertCandidate(items, run)

    def test_every_kind_of_unfinished_work_keeps_the_folder(self) -> None:
        def unpushed(copy: Path) -> None:
            self.fake.commit_file("new.txt", cwd=copy)

        # The cases share one origin, so a pushed commit needs a message of its own: the same
        # commit made by another case in the same second would count as pushed there.
        def pushed_not_landed(copy: Path) -> None:
            self.git("checkout", "-q", "-b", "feature", cwd=copy)
            self.fake.commit_file("new.txt", message="pushed_not_landed", cwd=copy)
            self.git("push", "-q", "-u", "origin", "feature", cwd=copy)

        def unpushed_on_another_branch(copy: Path) -> None:
            self.git("checkout", "-q", "-b", "side", cwd=copy)
            self.fake.commit_file("new.txt", cwd=copy)
            self.git("checkout", "-q", "main", cwd=copy)

        def only_a_tag(copy: Path) -> None:
            self.git("checkout", "-q", "--detach", cwd=copy)
            self.fake.commit_file("new.txt", cwd=copy)
            self.git("tag", "keep-me", cwd=copy)
            self.git("checkout", "-q", "main", cwd=copy)

        def edited(copy: Path) -> None:
            (copy / "README.md").write_text("changed\n", encoding="utf-8")

        def staged(copy: Path) -> None:
            edited(copy)
            self.git("add", "README.md", cwd=copy)

        def untracked(copy: Path) -> None:
            (copy / "notes.txt").write_text("mine\n", encoding="utf-8")

        def untracked_and_hidden_by_settings(copy: Path) -> None:
            untracked(copy)
            self.git("config", "status.showUntrackedFiles", "no", cwd=copy)

        def ignored_but_written_by_hand(copy: Path) -> None:
            self.write_sized_file(copy / "data" / "result.csv", 10)

        def stashed(copy: Path) -> None:
            edited(copy)
            self.git("stash", cwd=copy)

        def linked_worktree(copy: Path) -> None:
            self.git("worktree", "add", "-q", "--detach", str(self.tmp / "linked"), cwd=copy)

        def no_remote(copy: Path) -> None:
            self.git("remote", "remove", "origin", cwd=copy)

        def committed_on_a_detached_head(copy: Path) -> None:
            self.git("checkout", "-q", "--detach", cwd=copy)
            self.fake.commit_file("new.txt", cwd=copy)
            self.git("checkout", "-q", "main", cwd=copy)

        def branch_deleted(copy: Path) -> None:
            unpushed_on_another_branch(copy)
            self.git("branch", "-q", "-D", "side", cwd=copy)

        def detached_commit_without_a_reflog(copy: Path) -> None:
            self.git("config", "core.logAllRefUpdates", "false", cwd=copy)
            shutil.rmtree(copy / ".git" / "logs")
            committed_on_a_detached_head(copy)

        def pushed_from_a_detached_head(copy: Path) -> None:
            self.git("checkout", "-q", "--detach", cwd=copy)
            self.fake.commit_file("new.txt", message="pushed_from_a_detached_head", cwd=copy)
            self.git("push", "-q", "origin", "HEAD:refs/heads/detached", cwd=copy)

        def submodule_removed(copy: Path) -> None:
            # What `git submodule deinit` leaves: the repository, without its working tree.
            part = copy / ".git" / "modules" / "part"
            part.parent.mkdir()
            self.git("clone", "-q", "--bare", str(self.fake.origin), str(part), cwd=copy)

        def told_to_skip(copy: Path) -> None:
            self.git("update-index", "--skip-worktree", "README.md", cwd=copy)
            edited(copy)

        def told_to_assume_unchanged(copy: Path) -> None:
            self.git("update-index", "--assume-unchanged", "README.md", cwd=copy)
            edited(copy)

        def looks_elsewhere(copy: Path) -> None:
            untracked(copy)
            other = self.tmp / "elsewhere"
            other.mkdir()
            for name in ("README.md", ".gitignore"):
                (other / name).write_bytes((copy / name).read_bytes())
            self.git("config", "core.worktree", str(other), cwd=copy)

        cases = {
            committed_on_a_detached_head: "the reflog names a commit",
            branch_deleted: "the reflog names a commit",
            detached_commit_without_a_reflog: "unsure: the repository has no reflog",
            pushed_from_a_detached_head: "commits that are not in the default branch",
            submodule_removed: "repository of a submodule",
            told_to_skip: "git was told to hide",
            told_to_assume_unchanged: "git was told to hide",
            looks_elsewhere: "unsure: git looks at the files of another folder",
            unpushed: "holds unpushed commits",
            pushed_not_landed: "not in the default branch",
            unpushed_on_another_branch: "branch or tag that is not in the default branch",
            only_a_tag: "branch or tag that is not in the default branch",
            edited: "holds uncommitted changes",
            staged: "holds uncommitted changes",
            untracked: "holds uncommitted changes",
            untracked_and_hidden_by_settings: "holds uncommitted changes",
            ignored_but_written_by_hand: "ignored files that no tool rebuilds",
            stashed: "holds a git stash",
            linked_worktree: "linked worktrees",
            no_remote: "unsure: missing remote HEAD",
        }
        for change, reason in cases.items():
            with self.subTest(change.__name__):
                copy = self.clone(change.__name__)
                change(copy)
                items, run = self.scan_run(copy)
                self.assertKept(items, run, reason)

    def test_sparse_checkout_without_changes_is_a_candidate(self) -> None:
        copy = self.clone("sparse")
        self.git("update-index", "--skip-worktree", "README.md", cwd=copy)
        os.unlink(copy / "README.md")
        items, run = self.scan_run(copy)
        self.assertCandidate(items, run)

    def test_git_variables_of_a_hook_do_not_point_the_scan_elsewhere(self) -> None:
        copy = self.clone("hook")
        (copy / "notes.txt").write_text("mine\n", encoding="utf-8")
        other = self.clone("other")
        self.runner.env = {**self.env, "GIT_WORK_TREE": str(other)}
        items, run = self.scan_run(copy)
        self.assertKept(items, run, "holds uncommitted changes")

    def test_one_unfinished_repository_among_many_is_enough(self) -> None:
        first = self.clone("many")
        second = first.parent / "z-second"
        self.git("clone", "-q", str(self.fake.origin), str(second), cwd=first)
        self.fake.commit_file("new.txt", cwd=second)
        items, run = self.scan_run(first)
        self.assertKept(items, run, "holds unpushed commits")

    def test_repository_below_a_folder_a_tool_rebuilds_is_seen(self) -> None:
        copy = self.runs / "nested" / "build" / "copy"
        copy.parent.mkdir(parents=True)
        self.git("clone", "-q", str(self.fake.origin), str(copy), cwd=copy.parent)
        self.fake.commit_file("new.txt", cwd=copy)
        items, run = self.scan_run(copy)
        self.assertKept(items, run, "holds unpushed commits")

    def test_bare_repository_and_broken_repository_keep_the_folder(self) -> None:
        bare = self.runs / "bare" / "store.git"
        bare.parent.mkdir()
        self.git("clone", "-q", "--bare", str(self.fake.origin), str(bare), cwd=self.runs)
        items, run = self.scan_run(bare)
        self.assertKept(items, run, "holds a bare git repository")

        broken = self.runs / "broken" / "copy"
        self.write_sized_file(broken / ".git" / "HEAD", 10)
        items, run = self.scan_run(broken)
        self.assertKept(items, run, "unsure: ")

    def test_shared_copy_without_objects_of_its_own_is_a_candidate(self) -> None:
        feature = self.fake.add_worktree(self.tmp / "wt", new_branch="unlanded")
        head = self.fake.commit_file("new.txt", cwd=feature)

        def shared(name: str) -> Path:
            copy = self.clone(name, "--shared", source=self.fake.repo)
            self.git("checkout", "-q", "--detach", head, cwd=copy)
            return copy

        items, run = self.scan_run(shared("borrowed"))
        self.assertCandidate(items, run)

        own = shared("own-commit")
        self.fake.commit_file("mine.txt", cwd=own)
        items, run = self.scan_run(own)
        self.assertKept(items, run, "holds unpushed commits")

        dirty = shared("dirty")
        (dirty / "README.md").write_text("changed\n", encoding="utf-8")
        items, run = self.scan_run(dirty)
        self.assertKept(items, run, "holds uncommitted changes")

        lost = shared("lost-source")
        (lost / ".git" / "objects" / "info" / "alternates").write_text("/no/such/dir\n")
        items, run = self.scan_run(lost)
        self.assertKept(items, run, "unsure: ")

    def test_worktree_nested_in_a_run_folder(self) -> None:
        nested = self.fake.add_worktree(self.runs / "nested" / "wt", new_branch="feature")
        items, run = self.scan_run(nested)
        self.assertKept(items, run, "holds a linked git worktree")
        self.assertCandidate(items, nested, provider="git")

        self.fake.lock_worktree(nested)
        items, run = self.scan_run(nested)
        self.assertKept(items, run, "holds a locked git worktree")

    def test_worktree_directly_in_a_run_root_is_left_to_the_git_provider(self) -> None:
        unlanded = self.fake.add_worktree(self.runs / "unlanded", new_branch="unlanded")
        self.fake.commit_file("new.txt", cwd=unlanded)
        landed = self.fake.add_worktree(self.runs / "landed", new_branch="landed")
        for wt in (unlanded, landed):
            self.fake.set_age_hours(wt, OLD_DAYS * 24, now=self.now)
        items = self.scan()
        for wt in (unlanded, landed):
            self.assertKept(items, wt, "git worktree: judged as a worktree item")
        self.assertKept(items, unlanded, "unpushed; unmerged", provider="git")
        self.assertCandidate(items, landed, provider="git")

    def test_temp_folder_named_by_a_prefix_is_judged_the_same_way(self) -> None:
        machine = MachineConfig(temp_prefixes={"acme-*": "worker"})
        landed, unfinished = self.factory / "acme-landed", self.factory / "acme-unfinished"
        for copy in (landed, unfinished):
            self.git("clone", "-q", str(self.fake.origin), str(copy), cwd=self.factory)
        self.fake.commit_file("new.txt", cwd=unfinished)
        for copy in (landed, unfinished):
            self.fake.set_age_hours(copy, OLD_DAYS * 24, now=self.now)
        items = self.scan(machine=machine)
        self.assertCandidate(items, landed)
        self.assertKept(items, unfinished, "holds unpushed commits")


class TestWorktreesAndProjects(WholeFolderCase):
    def setUp(self) -> None:
        super().setUp()
        self.fake = fakegit.create_fake_repo(
            self.tmp / "repos", "sample", home=self.home, base_env=self.env,
            repo_parent=self.factory,
        )

    def test_sessions_in_the_repository_or_above_do_not_hold_its_worktrees(self) -> None:
        idle = self.fake.add_worktree(self.fake.repo / "trees" / "idle", new_branch="idle")
        busy = self.fake.add_worktree(self.fake.repo / "trees" / "busy", new_branch="busy")
        for wt in (idle, busy):
            self.fake.set_age_hours(wt, 48, now=self.now)
        self.runner.cwds = {
            50: str(self.fake.repo),
            51: str(self.factory),
            52: str(self.fake.repo / "trees"),
            53: str(busy),
        }
        items = self.scan(providers=[GitProvider()])
        self.assertCandidate(items, idle, provider="git")
        self.assertKept(items, busy, "in-use", provider="git")

    def test_process_that_starts_later_keeps_the_worktree_and_sets_its_flag(self) -> None:
        wt = self.fake.add_worktree(self.factory / "trees" / "one", new_branch="one")
        self.fake.set_age_hours(wt, 48, now=self.now)

        def later(number: int) -> None:
            if number == 2:
                self.runner.cwds = {60: str(wt)}

        self.runner.on_snapshot = later
        item = self.scan(providers=[GitProvider()])[f"git:{wt}"]
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertTrue(item.in_use)
        self.assertIn("in-use", item.flags)

    def test_file_written_to_a_worktree_after_the_look_keeps_it(self) -> None:
        wt = self.fake.add_worktree(self.factory / "trees" / "late", new_branch="late")
        self.fake.set_age_hours(wt, 48, now=self.now)

        def write_late(number: int) -> None:
            if number == 2:
                (wt / "new.txt").write_text("mine\n", encoding="utf-8")
                os.utime(wt / "new.txt", (self.now + 60, self.now + 60))

        self.runner.on_snapshot = write_late
        items = self.scan(providers=[GitProvider()])
        self.assertKept(items, wt, "changed while the scan ran", provider="git")

    def test_dependency_folder_belongs_to_its_project(self) -> None:
        repo = self.fake.repo
        (repo / "package.json").write_text("{}\n", encoding="utf-8")
        deps = repo / "node_modules"
        self.write_sized_file(deps / "x.js", 60 * 1024 * 1024, age_days=OLD_DAYS)
        old = self.now - OLD_DAYS * 86400
        self.fake.commit_file("package.json", "{}\n", commit_ts=old)
        self.fake.set_age_hours(repo, OLD_DAYS * 24, now=self.now)
        rules = load_default_rules().rules
        for cwd, held in ((repo, True), (self.factory, False), (self.work_dir, False)):
            self.runner.cwds = {50: str(cwd)}
            # The scan root lies above the project, so the project itself is not a root.
            items = self.scan(root=self.work_dir, rules=rules, providers=[FsProvider()])
            item = items[f"fs:{deps}"]
            self.assertEqual("in use" in item.reason, held, (str(cwd), item.reason))


class TestSizingAndTimeLimits(WholeFolderCase):
    @unittest.skipUnless(fakeproc.real_tools_work(), "real ps/lsof are blocked in this environment")
    def test_the_scan_does_not_mistake_its_own_du_for_a_user(self) -> None:
        run = self.run_folder("run")
        for name in ("ps", "lsof"):
            (self.bin_dir / name).unlink()
        du = self.bin_dir / "du"
        du.write_text('#!/bin/sh\nsleep 2\nexec /usr/bin/du "$@"\n', encoding="utf-8")
        self.runner = Runner(  # type: ignore[assignment]
            timeout=30.0, env={**self.env, "PATH": f"{self.bin_dir}:/usr/bin:/bin:/usr/sbin"}
        )
        # Two repositories make the git provider ask for the process snapshot early.
        for name in ("one", "two"):
            subprocess.run(["git", "init", "-q", str(self.factory / name)], check=True, env=self.env)
        self.assertCandidate(self.scan(), run)

    def test_one_slow_folder_does_not_leave_the_whole_batch_unsized(self) -> None:
        fast, slow = self.run_folder("fast"), self.run_folder("slow")

        class SlowDu(ProcRunner):
            def run(self, argv, *, timeout=None, cwd=None):
                if argv[0] == "du" and str(slow) in argv:
                    return RunResult(
                        tuple(argv), None, "", "", ok=False, unsure=True,
                        reason="du timed out after 10s", timed_out=True,
                    )
                return super().run(argv, timeout=timeout, cwd=cwd)

        self.runner = SlowDu(env=self.env)
        items = self.scan()
        self.assertCandidate(items, fast)
        self.assertKept(items, slow, "unsure: du timed out")

    def test_command_timeout_setting(self) -> None:
        path = self.config_dir / "machine.toml"
        for text, expected, warned in (
            ("", 10.0, False),
            ("command_timeout_seconds = 120\n", 120.0, False),
            ("command_timeout_seconds = 0\n", 10.0, True),
            ('command_timeout_seconds = "x"\n', 10.0, True),
        ):
            path.write_text(text, encoding="utf-8")
            warnings: list[str] = []
            machine = load_machine_config(path, home=self.home, warnings=warnings)
            self.assertEqual(machine.command_timeout_seconds, expected)
            self.assertEqual(bool(warnings), warned, warnings)


if __name__ == "__main__":
    unittest.main()
