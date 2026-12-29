"""`sweepsmith clones` on made-up repositories with a real git."""

import json
import os
import plistlib
import shutil
import subprocess
import sys
import unicodedata
import unittest
from pathlib import Path

try:
    import helpers
    from fakemac import FakeMacTestCase
except ImportError:  # pragma: no cover
    from tests import helpers
    from tests.fakemac import FakeMacTestCase

from sweepsmith.clones import remote_name
from sweepsmith.commands.clones import _cell
from sweepsmith.run import is_allowed_argv

# Made in two parts, so that no secret scanner takes the test for a leak.
SERVER = "https://example.org/acme/"
LOGIN_URL = "https://someone:" + "not-a-real-token@example.org/Acme/shop.git"


class ClonesTestCase(FakeMacTestCase):
    """~/Work with clones of repositories that lie in a folder playing the part of the server."""

    def setUp(self) -> None:
        super().setUp()
        self.work = self.home / "Work"
        self.server = self.tmp / "server" / "acme"
        self.work.mkdir()
        # The address of a server, answered by a folder.
        settings = self.tmp / "gitconfig"
        settings.write_text(f'[url "{self.server}/"]\n\tinsteadOf = {SERVER}\n', encoding="utf-8")
        self.env["GIT_CONFIG_GLOBAL"] = str(settings)
        self.server.mkdir(parents=True)
        self.out = self.tmp / "list.tsv"

    def git(self, where: Path, *args: str) -> str:
        done = subprocess.run(
            ["git", "-c", "user.name=T", "-c", "user.email=t@example.org", "-c", "init.defaultBranch=main",
             "-c", "protocol.file.allow=always", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
             "-C", str(where), *args],
            capture_output=True, text=True, env=self.env, check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    def commit(self, repo: Path, name: str, text: str = "x") -> str:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
        self.git(repo, "add", "-f", name)
        self.git(repo, "commit", "-q", "-m", name)
        return self.git(repo, "rev-parse", "HEAD")

    def clone(self, name: str, *, at: Path | None = None) -> Path:
        """A clone with everything pushed."""
        bare = self.server / f"{name}.git"
        repo = at or self.work / name
        if not bare.exists():
            self.git(self.tmp, "init", "-q", "--bare", str(bare))
            self.git(self.tmp, "clone", "-q", f"{SERVER}{name}.git", str(repo))
            self.commit(repo, "README")
            self.commit(repo, ".gitignore", "*.db\n.env\nnode_modules/\nlocal/\n*.log\n.mypy_cache/\nkeep.txt\n")
            self.git(repo, "push", "-q", "origin", "main")
        else:
            self.git(self.tmp, "clone", "-q", f"{SERVER}{name}.git", str(repo))
        return repo

    def rows(self, *args: str, ours: str = "acme", code: int = 0) -> list[dict[str, str]]:
        """Run the command and read its list back."""
        done = self.sweep("clones", "--root", str(self.work), "--out", str(self.out), "--ours", ours, *args)
        self.assertEqual(done.returncode, code, done.stderr + done.stdout)
        self.said = done.stdout + done.stderr
        lines = [line for line in self.out.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
        head = lines[0].split("\t")
        for line in lines[1:]:
            self.assertEqual(len(line.split("\t")), len(head), line)
        return [dict(zip(head, line.split("\t"), strict=True)) for line in lines[1:]]

    def row(self, path: Path, *args: str, **kw: str) -> dict[str, str]:
        for row in self.rows(*args, **kw):
            if row["path"] == str(path):
                return row
        raise AssertionError(f"{path} is not in the list:\n{self.out.read_text(encoding='utf-8')}")


class TestCanGo(ClonesTestCase):
    def test_clone_with_everything_on_origin_can_go(self) -> None:
        repo = self.clone("shop")
        (repo / "node_modules").mkdir()
        (repo / "node_modules" / "a.db").write_bytes(b"x")
        (repo / ".mypy_cache").mkdir()
        (repo / ".mypy_cache" / "c.db").write_bytes(b"x")
        (repo / ".DS_Store").write_bytes(b"x")
        row = self.row(repo)
        self.assertEqual((row["suggestion"], row["why"]), ("can go", "everything is on origin"))
        self.assertGreater(int(row["bytes"]), 0)
        self.assertEqual(row["last_work"][:2], "20")

    def test_nothing_changes_on_disk(self) -> None:
        repo = self.clone("shop")
        (repo / "README").write_text("changed", encoding="utf-8")
        self.git(repo, "stash")
        before = helpers.snapshot_tree(self.work), helpers.snapshot_tree(self.server)
        self.rows()
        self.assertEqual(before, (helpers.snapshot_tree(self.work), helpers.snapshot_tree(self.server)))

    def test_old_commits_of_the_log_and_log_files_are_told_but_do_not_hold(self) -> None:
        repo = self.clone("shop")
        self.commit(repo, "try")
        self.git(repo, "reset", "-q", "--hard", "HEAD~1")
        (repo / "run.log").write_text("x", encoding="utf-8")
        row = self.row(repo)
        self.assertEqual(row["suggestion"], "can go")
        self.assertIn("1 replaced commits", row["why"])
        self.assertIn("1 ignored log files", row["why"])


class TestPushFirst(ClonesTestCase):
    def check(self, repo: Path, why: str, **cells: str) -> None:
        row = self.row(repo)
        self.assertEqual(row["suggestion"], "push first", row["why"])
        self.assertIn(why, row["why"])
        for name, value in cells.items():
            self.assertEqual(row[name], value, name)

    def test_commit(self) -> None:
        repo = self.clone("shop")
        self.commit(repo, "a")
        self.commit(repo, "b")
        self.check(repo, "2 commits", unpushed="2", local_branches="1")

    def test_commit_on_another_branch(self) -> None:
        repo = self.clone("shop")
        self.git(repo, "checkout", "-q", "-b", "idea")
        self.commit(repo, "a")
        self.git(repo, "checkout", "-q", "main")
        self.check(repo, "1 commits", unpushed="1", local_branches="1", branch="main")

    def test_commit_whose_branch_was_deleted_on_origin(self) -> None:
        # The clone still remembers it as pushed.
        repo = self.clone("shop")
        self.git(repo, "checkout", "-q", "-b", "idea")
        self.commit(repo, "a")
        self.git(repo, "push", "-q", "origin", "idea")
        self.git(self.server / "shop.git", "branch", "-D", "idea")
        self.check(repo, "origin moved on", unpushed="0")

    def test_origin_that_moved_on(self) -> None:
        repo = self.clone("shop")
        other = self.clone("shop", at=self.tmp / "other")
        self.commit(other, "later")
        self.git(other, "push", "-q", "origin", "main")
        self.check(repo, "origin moved on")

    def test_commit_kept_only_by_a_pull_request_is_on_origin(self) -> None:
        repo = self.clone("shop")
        self.git(repo, "checkout", "-q", "-b", "idea")
        head = self.commit(repo, "a")
        self.git(repo, "push", "-q", "origin", "idea")
        bare = self.server / "shop.git"
        self.git(bare, "update-ref", "refs/pull/7/head", head)
        self.git(bare, "branch", "-D", "idea")
        self.assertEqual(self.row(repo)["suggestion"], "can go")

    def test_stash(self) -> None:
        repo = self.clone("shop")
        for text in ("one", "two"):
            (repo / "README").write_text(text, encoding="utf-8")
            self.git(repo, "stash")
        self.check(repo, "2 stashes", stash="2")

    def test_changed_and_untracked_files(self) -> None:
        repo = self.clone("shop")
        (repo / "README").write_text("changed", encoding="utf-8")
        (repo / "notes").mkdir()
        (repo / "notes" / "a.py").write_text("x", encoding="utf-8")
        self.check(repo, "1 changed files", changed="1", untracked="1")

    def test_tag(self) -> None:
        repo = self.clone("shop")
        self.git(repo, "tag", "-m", "x", "v1")
        self.git(repo, "tag", "plain")
        self.check(repo, "2 tags", local_tags="2")
        self.git(repo, "push", "-q", "origin", "v1", "plain")
        self.assertEqual(self.row(repo)["suggestion"], "can go")

    def test_tag_that_says_something_else_on_origin(self) -> None:
        repo = self.clone("shop")
        self.git(repo, "tag", "v1", "HEAD~1")
        self.git(repo, "push", "-q", "origin", "v1")
        self.git(repo, "tag", "-f", "v1", "HEAD")
        self.check(repo, "1 tags", local_tags="1")

    def test_commit_under_another_kind_of_ref(self) -> None:
        repo = self.clone("shop")
        head = self.commit(repo, "a")
        self.git(repo, "update-ref", "refs/saved/one", head)
        self.git(repo, "reset", "-q", "--hard", "HEAD~1")
        self.check(repo, "1 other refs", unpushed="1")


class TestAsk(ClonesTestCase):
    def test_keys_and_data_have_rows_of_their_own(self) -> None:
        repo = self.clone("shop")
        (repo / ".env").write_text("NAME=value-that-must-not-be-shown", encoding="utf-8")
        (repo / "orders.db").write_bytes(os.urandom(3000))
        (repo / "local").mkdir()
        (repo / "local" / "weights.bin").write_bytes(os.urandom(3000))
        (repo / "keep.txt").write_text("x", encoding="utf-8")
        found = {row["path"]: row for row in self.rows()}
        row = found[str(repo)]
        self.assertEqual((row["suggestion"], row["secrets"]), ("ask", "1"))
        for text in ("1 files with keys", "2 data files", "1 ignored entries"):
            self.assertIn(text, row["why"])
        self.assertEqual(row["codes"], "secret,data,ignored")
        self.assertEqual(found[str(repo / ".env")]["kind"], "secret")
        self.assertEqual(found[str(repo / "keep.txt")]["kind"], "local")
        self.assertEqual(found[str(repo / "orders.db")]["kind"], "data")
        self.assertEqual(found[str(repo / "local")]["belongs_to"], str(repo))
        self.assertNotIn("must-not-be-shown", self.out.read_text(encoding="utf-8"))

    def test_more_local_entries_than_the_list_can_hold(self) -> None:
        repo = self.clone("shop")
        for number in range(501):
            (repo / f"{number}.db").write_bytes(b"x")
        row = self.row(repo)
        self.assertEqual(row["suggestion"], "keep")
        self.assertIn("501 local entries", row["why"])

    def test_key_in_a_new_folder_is_seen(self) -> None:
        repo = self.clone("shop")
        (repo / "deploy").mkdir()
        (repo / "deploy" / "id_rsa").write_text("x", encoding="utf-8")
        self.assertEqual(self.row(repo)["suggestion"], "ask")
        self.assertEqual(self.row(repo / "deploy")["kind"], "secret")

    def test_no_origin(self) -> None:
        repo = self.work / "idea"
        self.git(self.tmp, "init", "-q", str(repo))
        self.commit(repo, "a")
        row = self.row(repo)
        self.assertEqual((row["suggestion"], row["unpushed"], row["remote"]), ("ask", "1", ""))

    def test_origin_on_this_disk(self) -> None:
        first = self.clone("shop")
        second = self.work / "second"
        self.git(self.tmp, "clone", "-q", str(first), str(second))
        row = self.row(second)
        self.assertEqual(row["suggestion"], "ask")
        self.assertIn("a folder on this disk", row["why"])

    def test_someone_elses_repository(self) -> None:
        repo = self.clone("shop")
        self.assertEqual(self.row(repo, ours="me")["suggestion"], "can go")
        self.commit(repo, "a")
        row = self.row(repo, ours="me")
        self.assertEqual((row["suggestion"], row["ours"]), ("ask", "no"))

    def test_folder_outside_git(self) -> None:
        self.clone("shop", at=self.work / "group" / "shop")
        self.put(self.work / "group" / "plans" / "a.txt", 0.1)
        self.put(self.work / "loose.csv", 0.1)
        (self.work / "nothing").mkdir()
        found = {row["path"]: row for row in self.rows()}
        self.assertEqual(found[str(self.work / "group" / "plans")]["suggestion"], "ask")
        self.assertEqual(found[str(self.work / "loose.csv")]["suggestion"], "ask")
        self.assertEqual(found[str(self.work / "nothing")]["suggestion"], "can go")
        self.assertEqual(found[str(self.work / "group" / "shop")]["suggestion"], "can go")
        self.assertNotIn(str(self.work / "group"), found)

    def test_other_things_in_a_personal_folder_are_not_named(self) -> None:
        self.clone("shop")
        desk = self.home / "Desktop"
        self.put(desk / "letter.txt", 0.1)
        repo = self.clone("tool", at=desk / "old" / "tool")
        self.put(desk / "old" / "diary.txt", 0.1)
        away = self.clone("agent", at=self.home / ".robot" / "trees" / "agent")
        found = {row["path"] for row in self.rows(
            "--repos-in", "~/Desktop", "--repos-in", "~/.robot/trees", "--repos-in", "~/nowhere")}
        self.assertEqual(found, {str(self.work / "shop"), str(repo), str(away)})
        self.assertNotIn("letter", self.out.read_text(encoding="utf-8"))
        self.assertIn("nowhere", self.said)

    def test_hidden_change_submodule_and_lfs(self) -> None:
        repo = self.clone("shop")
        self.git(repo, "update-index", "--assume-unchanged", "README")
        self.assertIn("told to hide", self.row(repo)["why"])
        self.git(repo, "update-index", "--no-assume-unchanged", "README")
        (repo / ".git" / "lfs" / "objects").mkdir(parents=True)
        self.assertIn("git-lfs", self.row(repo)["why"])
        shutil.rmtree(repo / ".git" / "lfs")
        (repo / ".git" / "modules" / "x").mkdir(parents=True)
        row = self.row(repo)
        self.assertEqual(row["suggestion"], "ask")
        self.assertIn("submodule", row["why"])


class TestKeep(ClonesTestCase):
    def check(self, repo: Path, why: str, *args: str) -> None:
        row = self.row(repo, *args)
        self.assertEqual(row["suggestion"], "keep", row["why"])
        self.assertIn(why, row["why"])

    def test_recent_work(self) -> None:
        self.check(self.clone("shop"), "worked on 60 days ago", "--active-days", "61")

    def test_origin_that_does_not_answer(self) -> None:
        repo = self.clone("shop")
        shutil.rmtree(self.server / "shop.git")
        self.check(repo, "gave no answer")

    def test_running_process(self) -> None:
        repo = self.clone("shop")
        self.env["FAKE_LSOF_OPEN_PATHS"] = str(repo / "README")
        self.check(repo, "a running process uses it")

    def test_scheduled_job(self) -> None:
        repo, other = self.clone("shop"), self.clone("shop2")
        jobs = self.home / "Library" / "LaunchAgents"
        jobs.mkdir(parents=True)
        (jobs / "com.acme.shop.plist").write_bytes(
            plistlib.dumps({"Label": "x", "ProgramArguments": [f"{repo}/run.sh", "secret-argument"]})
        )
        self.check(repo, "job com.acme.shop")
        self.assertEqual(self.row(other)["suggestion"], "can go")
        self.assertNotIn("secret-argument", self.out.read_text(encoding="utf-8"))

    def test_scheduled_job_whose_script_goes_there(self) -> None:
        repo = self.clone("shop")
        script = self.home / "nightly.sh"
        script.write_text('cd "$HOME/Work/shop" && make\n', encoding="utf-8")
        jobs = self.home / "Library" / "LaunchAgents"
        jobs.mkdir(parents=True)
        # Real job files have such comments, which the parser refuses.
        (jobs / "com.acme.night.plist").write_text(
            f'<?xml version="1.0"?><!-- a -- b --><plist version="1.0"><dict><key>Program</key>'
            f"<string>{script}</string></dict></plist>", encoding="utf-8")
        self.check(repo, "job com.acme.night")

    def test_command_linked_from_the_shell_path(self) -> None:
        repo = self.clone("shop")
        bins = self.home / ".local" / "bin"
        bins.mkdir(parents=True)
        (bins / "shop").symlink_to(repo / "README")
        self.check(repo, "~/.local/bin/shop")

    def test_tool_installed_from_the_clone(self) -> None:
        repo = self.clone("shop")
        site = self.home / ".local/share/uv/tools/shop/lib/python3.13/site-packages"
        site.mkdir(parents=True)
        (site / "_editable.pth").write_text(f"{repo}/src\n", encoding="utf-8")
        self.check(repo, "tool shop")

    def test_clone_named_in_the_settings_of_a_program(self) -> None:
        repo = self.clone("shop")
        folder = self.home / "robot" / "conf"
        folder.mkdir(parents=True)
        (folder / "jobs.json").write_text('{"repo": "~/Work/shop"}', encoding="utf-8")
        other = self.clone("shop-old")
        self.assertEqual(self.row(repo)["suggestion"], "can go")
        self.check(repo, "~/robot/conf/jobs.json", "--named-in", "~/robot")
        self.assertEqual(self.row(other, "--named-in", "~/robot")["suggestion"], "can go")
        (folder / "jobs.json").write_text('os.path.join(HOME, "Work/shop/run")', encoding="utf-8")
        self.check(repo, "~/robot/conf/jobs.json", "--named-in", str(folder / "jobs.json"))

    def test_folder_a_container_has_open(self) -> None:
        repo = self.clone("shop")
        helpers._write_executable(
            self.bin_dir / "docker", f"#!/bin/sh\nprintf 'web\\t/host_mnt{repo}/data,volume\\n'\n"
        )
        self.check(repo, "container web")

    def test_clones_of_a_repository_that_stays(self) -> None:
        repo, other = self.clone("shop"), self.clone("workshop")
        self.check(repo, "on the list of what stays", "--keep-remote", "Acme/Shop")
        self.assertEqual(self.row(other, "--keep-remote", "shop")["suggestion"], "can go")

    def test_owner_list_and_protected(self) -> None:
        self.check(self.clone("keepme-shop"), "on the list of what stays")
        repo = self.clone("vault")
        self.write_machine(protected=[str(repo)])
        self.check(repo, "on the list of what stays")

    def test_folder_refused_in_the_suggestions_stays_under_every_spelling(self) -> None:
        repo = self.clone(unicodedata.normalize("NFC", "Örnek"))
        file = self.state_dir / "suggestions" / "declined.jsonl"
        file.parent.mkdir(parents=True)
        for path in (repo, repo / "node_modules", self.work):
            for spelled in (str(path), str(path).upper(), unicodedata.normalize("NFD", str(path))):
                file.write_text(json.dumps({"key": f"path:{spelled}", "name": "x"}) + "\n", encoding="utf-8")
                self.check(repo, "refused before")
        file.write_text("not a list\n", encoding="utf-8")
        self.assertEqual(self.sweep("clones", "--root", str(self.work), "--out", str(self.out)).returncode, 2)
        file.unlink()
        for spelled in (str(repo).upper(), unicodedata.normalize("NFD", str(repo / "README"))):
            self.write_machine(protected=[spelled])
            self.check(repo, "on the list of what stays")

    def test_merge_under_way(self) -> None:
        repo = self.clone("shop")
        (repo / ".git" / "MERGE_HEAD").write_text(self.git(repo, "rev-parse", "HEAD"), encoding="utf-8")
        self.check(repo, "a merge, rebase or lock is open")

    def test_clone_that_lends_its_objects(self) -> None:
        repo = self.clone("shop")
        self.git(self.tmp, "clone", "-q", "--shared", str(repo), str(self.work / "borrower"))
        self.check(repo, "another clone reads its objects")

    def test_broken_repository(self) -> None:
        repo = self.work / "broken"
        (repo / ".git").mkdir(parents=True)
        self.check(repo, "git gave no answer")

    def test_time_is_up(self) -> None:
        self.check(self.clone("shop"), "time was up", "--budget-seconds", "0.000001")


class TestCheckouts(ClonesTestCase):
    def test_linked_checkouts_have_rows_and_hold_their_clone(self) -> None:
        repo = self.clone("shop")
        inside, away = repo / "trees" / "one", self.home / "away"
        self.git(repo, "worktree", "add", "-q", "-b", "one", str(inside))
        self.git(repo, "worktree", "add", "-q", "--detach", str(away))
        found = {row["path"]: row for row in self.rows()}
        self.assertEqual(found[str(inside)]["suggestion"], "can go")
        self.assertEqual(found[str(away)]["belongs_to"], str(repo))
        row = found[str(repo)]
        self.assertEqual((row["suggestion"], row["checkouts"], row["untracked"]), ("can go", "2", "0"))
        self.assertIn("linked checkouts go first", row["why"])

        (away / "new.py").write_text("x", encoding="utf-8")
        self.assertIn("away, which hangs on it, is not on origin yet", self.row(repo)["why"])
        self.assertEqual(self.row(away)["suggestion"], "push first")
        self.git(repo, "worktree", "lock", str(inside))
        row = self.row(repo)
        self.assertEqual(row["suggestion"], "keep")
        self.assertIn("one, which hangs on it, stays", row["why"])

    def test_commit_on_a_detached_checkout(self) -> None:
        repo = self.clone("shop")
        away = self.home / "away"
        self.git(repo, "worktree", "add", "-q", "--detach", str(away))
        self.commit(away, "a")
        row = self.row(away)
        self.assertEqual((row["suggestion"], row["unpushed"], row["branch"]), ("push first", "1", "(detached)"))
        self.assertEqual(self.row(repo)["suggestion"], "push first")

    def test_missing_checkout_stays(self) -> None:
        repo = self.clone("shop")
        away = self.home / "away"
        self.git(repo, "worktree", "add", "-q", "--detach", str(away))
        shutil.rmtree(away)
        self.assertIn("its folder is gone", self.row(away)["why"])

    def test_repository_inside_another(self) -> None:
        outer = self.clone("outer")
        inner = outer / "local" / "inner"
        self.clone("inner", at=inner)
        found = {row["path"]: row for row in self.rows()}
        self.assertEqual(found[str(inner)]["suggestion"], "can go")
        self.assertEqual(found[str(outer)]["suggestion"], "ask")
        self.assertIn("holds another repository", found[str(outer)]["why"])

    def test_partial_clone_is_judged_without_a_download(self) -> None:
        self.clone("shop")
        other = self.clone("shop", at=self.tmp / "other")
        self.git(self.server / "shop.git", "config", "uploadpack.allowFilter", "true")
        part = self.work / "part"
        self.git(self.tmp, "clone", "-q", "--filter=blob:none", f"file://{self.server}/shop.git", str(part))
        self.git(part, "remote", "set-url", "origin", f"{SERVER}shop.git")
        self.assertEqual(self.row(part)["suggestion"], "can go")
        self.commit(other, "later")
        self.git(other, "push", "-q", "origin", "main")
        before = sorted(p.name for p in (part / ".git" / "objects").rglob("*"))
        self.assertIn("origin moved on", self.row(part)["why"])
        self.assertEqual(before, sorted(p.name for p in (part / ".git" / "objects").rglob("*")))

    def test_two_clones_of_one_origin_and_a_bare_one(self) -> None:
        repo = self.clone("shop")
        twin = self.clone("shop", at=self.work / "twin")
        self.git(self.tmp, "clone", "-q", "--bare", f"{SERVER}shop.git", str(self.work / "bare"))
        found = {row["path"]: row for row in self.rows()}
        self.assertEqual({found[str(p)]["copies"] for p in (repo, twin, self.work / "bare")}, {"3"})
        self.assertEqual(found[str(self.work / "bare")]["kind"], "bare")
        self.assertEqual(found[str(self.work / "bare")]["suggestion"], "can go")


class TestListFile(ClonesTestCase):
    def test_strange_names_stay_on_one_line(self) -> None:
        repo = self.clone("shop")
        name = "a\tb\nc.db"
        (repo / name).write_bytes(b"x")
        self.assertIn(f"{repo}/a\\tb\\nc.db", {row["path"] for row in self.rows()})
        self.assertEqual(_cell("a\\tb"), "a\\\\tb")

    def test_names_that_are_not_text(self) -> None:
        if sys.platform == "darwin":
            self.skipTest("APFS takes only UTF-8 names")
        repo = self.clone("shop")
        with open(os.path.join(os.fsencode(repo), b"caf\xe9.db"), "wb") as handle:
            handle.write(b"x")
        self.assertEqual(self.row(repo)["suggestion"], "keep")

    def test_file_of_someone_else_is_not_replaced(self) -> None:
        self.clone("shop")
        self.out.write_text("my notes\n", encoding="utf-8")
        done = self.sweep("clones", "--root", str(self.work), "--out", str(self.out))
        self.assertEqual(done.returncode, 2)
        self.assertEqual(self.out.read_text(encoding="utf-8"), "my notes\n")

    def test_turkish_and_no_sizes(self) -> None:
        self.clone("shop")
        done = self.sweep("clones", "--root", str(self.work), "--out", str(self.out), "--lang", "tr", "--no-sizes")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("kalkabilir: 1 (0.0 GB, 1 boyu ölçülmedi)", done.stdout)
        text = self.out.read_text(encoding="utf-8")
        self.assertIn("onay\toneri\ttur\tyol", text)
        self.assertIn("her şeyi GitHub'da", text)
        self.assertEqual(self.out.stat().st_mode & 0o077, 0)

    def test_no_root(self) -> None:
        self.assertEqual(self.sweep("clones", "--out", str(self.out)).returncode, 2)


class TestParts(unittest.TestCase):
    def test_remote_name_drops_the_login(self) -> None:
        for url in (LOGIN_URL, "git@example.org:Acme/shop.git", "ssh://git@example.org:22/Acme/shop/",
                    "https://example.org/Acme/shop"):
            self.assertEqual(remote_name(url), "example.org/Acme/shop", url)
        self.assertEqual(remote_name("/srv/x.git"), "local:/srv/x.git")

    def test_git_command_line_is_narrow(self) -> None:
        oid = "a" * 40
        self.assertTrue(is_allowed_argv(["git", "-C", "/r", "rev-list", "--ignore-missing", "--no-walk", oid]))
        self.assertTrue(is_allowed_argv(["git", "rev-list", "--ignore-missing", "--reflog", "--not", oid]))
        for bad in ("--output=x", "--use-bitmap-index", "main", "--stdin", "@{u}"):
            self.assertFalse(is_allowed_argv(["git", "rev-list", "--ignore-missing", bad]), bad)


if __name__ == "__main__":
    unittest.main()
