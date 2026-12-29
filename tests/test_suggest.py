"""Tests for `sweepsmith suggest` and `sweepsmith answer` on a made-up Mac home folder."""

from __future__ import annotations

import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

try:
    import helpers
    from fakemac import MIB, FakeMacTestCase
except ImportError:  # pragma: no cover
    from tests import helpers
    from tests.fakemac import MIB, FakeMacTestCase

from sweepsmith.answers import AnswerError, parse_picks
from sweepsmith.exclude import parse_exclude_lines
from sweepsmith.messages import KindText, _EN, _TR
from sweepsmith.molelist import parse_preview, parse_size
from sweepsmith.neversuggest import NeverGuard, is_secret_name
from sweepsmith.proposals import KNOWN_KINDS
from sweepsmith.realsize import CloneInfo, measure
from sweepsmith.run import (
    DisallowedCommandError,
    is_allowed_argv,
    is_allowed_mover,
    run_mover,
    run_readonly,
)
from sweepsmith.suggest import SuggestionList



class TestList(FakeMacTestCase):
    def test_each_line_says_what_where_gain_use_effect_and_risk(self) -> None:
        self.build_home()
        proc = self.sweep("suggest", "--lang", "tr")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = proc.stdout.strip().split("\n")
        self.assertLessEqual(len(rows), 10)
        numbered = [row for row in rows if re.match(r"^\d+\. ", row)]
        self.assertEqual(len(numbered), 6, proc.stdout)
        for row in numbered:
            self.assertRegex(row, r"\(.+\): [\d,]+ [GM]B açılır.*son kullanım .+\. Silinirse .+\. "
                                  r"(Güvenli|Sana sorulur)")
        self.assertIn("Homebrew önbelleği (~/Library/Caches/Homebrew): 6 MB açılır", proc.stdout)
        leftover = next(row for row in numbered if "com.gone.player" in row)
        self.assertIn("4 MB açılır", leftover)
        self.assertTrue(leftover.endswith("Sana sorulur."))

    def test_nothing_is_touched_and_only_the_state_folder_is_written(self) -> None:
        self.build_home()

        def look() -> list[dict[str, tuple[int, int, int]]]:
            trees = [helpers.snapshot_tree(self.home), helpers.snapshot_tree(self.user_dir)]
            # Python itself tries the temp folder with a file when it looks for one.
            del trees[1]["T"]
            return trees

        before = look()
        self.suggest()
        self.assertEqual(before, look())
        self.assertEqual([p.name for p in self.state_dir.rglob("*") if p.is_file()], ["current.json"])

    def test_small_gains_are_one_line_in_their_own_group(self) -> None:
        self.build_home()
        found = self.suggest()
        low = [line for line in found["lines"] if line["group"] == "low"]
        self.assertEqual([sorted(line["names"]) for line in low], [["Small", "Tiny"]])
        self.assertEqual(found["lines"][-1], low[0])
        text = self.sweep("suggest", "--new", "--max-lines", "5").stdout
        self.assertEqual(len(text.strip().split("\n")), 5)
        self.assertIn("2 app caches", text)
        self.assertIn("more lines are in the full list", text)

    def test_long_list_never_exceeds_ten_lines_in_either_language(self) -> None:
        for idx in range(30):
            self.put(self.home / f"Library/Caches/App{idx}/x", 1.1 + idx / 50)
        self.age(self.home / "Library")
        trash = self.home / ".Trash"
        self.put(trash / "old", 1)
        for lang in ("en", "tr"):
            rows = self.sweep("suggest", "--new", "--lang", lang).stdout.strip().split("\n")
            self.assertEqual(len(rows), 10)
            self.assertTrue(rows[-1].count("1, 3"))

    def test_the_gain_leaves_out_what_a_hard_link_elsewhere_still_holds(self) -> None:
        blob = self.put(self.home / "Library/Caches/Linked/blob", 4)
        self.put(self.home / "Library/Caches/Linked/own", 2)
        keep = self.home / "work" / "blob"
        keep.parent.mkdir()
        os.link(blob, keep)
        line = self.suggest()["lines"][0]
        self.assertAlmostEqual(line["frees"] / MIB, 2, delta=0.1)
        self.assertAlmostEqual(line["shared"] / MIB, 4, delta=0.1)

    def test_installed_apps_and_their_makers_keep_their_data(self) -> None:
        self.build_home()
        base = self.home / "Library/Application Support"
        self.put(base / "com.acme.viewer/db", 3)
        self.put(base / "com.apple.something/db", 3)
        self.put(base / "PlainName/db", 3)
        self.age(self.home / "Library")
        shown = self.paths(self.suggest())
        for name in ("com.acme.editor", "com.acme.viewer", "com.apple.something", "PlainName"):
            self.assertNotIn(str(base / name), shown)
        self.assertIn(str(base / "com.gone.player"), shown)

    def test_leftovers_need_a_readable_list_of_installed_apps(self) -> None:
        self.build_home()
        (self.apps / "Broken.app").mkdir()
        self.assertFalse([p for p in self.paths(self.suggest()) if "com.gone.player" in p])

    def test_one_fresh_folder_keeps_all_data_of_a_removed_app(self) -> None:
        self.build_home()
        # Its container was written to just now; the data next to it is as old as before.
        self.age(self.home / "Library/Containers/com.gone.player", -self.clock_days)
        shown = [p for p in self.paths(self.suggest()) if "com.gone.player" in p]
        self.assertEqual(shown, [])

    def test_a_waiting_list_is_shown_again_until_it_is_answered(self) -> None:
        self.build_home()
        first = json.loads(self.sweep("suggest", "--json").stdout)
        self.put(self.home / "Library/Caches/Later/x", 9)
        again = json.loads(self.sweep("suggest", "--json").stdout)
        self.assertEqual(first, again)
        old = json.loads(self.sweep("suggest", "--json", clock_days=self.clock_days + 8).stdout)
        self.assertNotEqual(first["list_id"], old["list_id"])

    def test_idle_simulators_go_with_their_own_command(self) -> None:
        base = self.home / "Library/Developer/CoreSimulator/Devices"
        ids = ["0E2A6B0C-1111-2222-3333-444455556666", "0E2A6B0C-1111-2222-3333-444455557777", "x; rm y"]
        for name, state in zip(ids, (1, 3, 1), strict=True):
            self.put(base / name / "data/blob", 3)
            (base / name / "device.plist").write_bytes(
                plistlib.dumps({"name": "Phone", "state": state})
            )
        found = self.suggest()
        self.assertEqual(
            [line["commands"] for line in found["lines"]], [[f"xcrun simctl delete {ids[0]}"]]
        )

    def test_landed_checkouts_and_build_output_come_from_the_scan(self) -> None:
        project = self.home / "Projects" / "site"
        self.put(project / "Cargo.toml", 0.001)
        self.put(project / "target" / "debug" / "lib", 12)
        self.age(project)
        found = self.suggest("--root", str(self.home / "Projects"))
        line = next(x for x in found["lines"] if x["kind"] == "build")
        self.assertEqual(line["names"], ["site/target"])
        self.assertEqual(line["risk"], "safe")


class TestNeverSuggested(FakeMacTestCase):
    def assert_absent(self, found: dict[str, object], *paths: Path) -> None:
        for path in paths:
            for shown in self.paths(found):
                self.assertFalse(
                    shown == str(path) or str(path).startswith(shown + "/") or shown.startswith(f"{path}/"),
                    f"{shown} was suggested although {path} must stay",
                )

    def test_mole_and_inventory_cannot_bring_in_what_is_never_offered(self) -> None:
        home = self.home
        stay = [
            home / ".ssh",
            home / ".aws/config",
            home / ".claude/projects",
            home / ".gemini/antigravity-cli",
            home / ".codex",
            home / "Library/Application Support/Claude",
            home / "Library/Application Support/Slack",
            home / "Library/Containers/net.whatsapp.WhatsApp",
            home / "Library/Messages",
            home / "Library/Mail",
            home / "Library/Keychains",
            home / "Documents/plan",
            home / "Downloads/film",
            home / "Data/only-copy/part-1",
            home / "work/keepme-model",
            home / "work/.env.production",
            home / "Library/Caches",
            home / "Library",
            self.state_dir,
            home / ".config/sweepsmith",
        ]
        for path in stay:
            self.put(path / "x", 2)
        self.age(home / "work")
        listing = "\n".join(f"{path}  # 2MB" for path in stay) + "\n/\n/Library/Caches/x  # 9GB\n"
        self.fake_mole(listing)
        rows = [
            {"kind": "other", "name": path.name, "path": str(path), "size_bytes": 9,
             "reinstall": "easy", "risk": "low", "recommendation": "remove"}
            for path in stay
        ]
        found = self.suggest("--inventory", str(self.inventory(rows)))
        caches = home / "Library/Caches"
        self.assert_absent(found, *[p for p in stay if p not in (caches, home / "Library")])
        self.assertNotIn(str(caches), self.paths(found))
        self.assertNotIn(str(home / "Library"), self.paths(found))
        self.assertEqual(self.paths(found), {str(caches / "x")})
        self.assertGreaterEqual(len(found["left"]), len(stay))

    def test_the_saved_states_of_an_editor_in_a_cache_folder_stay(self) -> None:
        self.put(self.home / "Library/Caches/JetBrains/Idea2026.3/caches/x", 5)
        self.assertIn(str(self.home / "Library/Caches/JetBrains"), self.paths(self.suggest()))
        self.put(self.home / "Library/Caches/JetBrains/Idea2026.3/LocalHistory/changes", 1)
        self.assertNotIn(str(self.home / "Library/Caches/JetBrains"), self.paths(self.suggest()))

    def test_a_folder_with_keys_or_conversations_inside_stays(self) -> None:
        cases = {
            "holds-key": "deep/er/id_ed25519",
            "holds-env": "app/.env",
            "holds-agent-chats": "home/.gemini/antigravity-cli/state",
            "holds-claude-chats": "home/.claude/projects/p/1.jsonl",
            "holds-conversations": "out/conversations/1.pb",
            "holds-owner-folder": "x/keepme/data",
        }
        for name, inner in cases.items():
            self.put(self.temp / name / inner, 2)
        self.put(self.temp / "plain/out.bin", 2)
        found = self.suggest()
        self.assertEqual(self.paths(found), {str(self.temp / "plain")})
        self.assertEqual(sum(row["count"] for row in found["left"]), len(cases))
        self.assertLess(len(found["left"]), len(cases))

    def test_a_token_in_a_cache_keeps_the_cache(self) -> None:
        self.put(self.home / ".cache/tool/token", 0.001)
        self.put(self.home / ".cache/tool/data", 3)
        self.put(self.home / ".cache/pip/a/b/c/credentials.py", 3)
        self.assertEqual(self.paths(self.suggest()), {str(self.home / ".cache/pip")})

    def git(self, repo: Path, *args: str) -> None:
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
            check=True, env=self.env, capture_output=True,
        )

    def test_a_folder_of_dot_cache_that_no_known_tool_made_is_not_called_a_cache(self) -> None:
        self.put(self.home / ".cache/research/results.csv", 3)
        self.put(self.home / ".cache/uv/wheels/x", 4)
        lines = self.suggest()["lines"]
        self.assertEqual(
            [(x["names"], x["kind"], x["risk"]) for x in lines],
            [(["uv"], "cache", "safe"), (["research"], "other", "ask")],
        )

    def test_work_in_a_cache_keeps_the_cache(self) -> None:
        caches = self.home / "Library/Caches"
        self.git(caches / "Dirty/repo", "init", "-q")
        self.put(caches / "Dirty/repo/new.py", 2)
        self.put(caches / "Alone/repo/a.txt", 2)
        self.git(caches / "Alone/repo", "init", "-q")
        self.git(caches / "Alone/repo", "add", ".")
        self.git(caches / "Alone/repo", "commit", "-qm", "never pushed")
        self.git(caches / "Cloned/repo", "init", "-q")
        self.git(caches / "Cloned/repo", "remote", "add", "origin", "https://example.com/tool")
        self.put(caches / "Cloned/repo/new.py", 2)
        self.git(caches / "Tool/bare", "init", "-q", "--bare")
        self.put(caches / "Tool/bare/objects/pack/x", 2)
        project = self.home / "Projects/app/cache"
        self.git(project, "init", "-q")
        self.put(project / "src/work.py", 2)
        gone = self.home / "Library/Application Support/com.gone.player"
        self.git(gone / "own.git", "init", "-q", "--bare")
        self.put(gone / "own.git/objects/pack/x", 2)
        self.age(gone)
        self.fake_mole(f"{project}  # 2MB\n")
        self.assertEqual(self.paths(self.suggest()), {str(caches / "Tool")})

    def test_a_project_folder_called_cache_is_not_called_a_cache(self) -> None:
        self.put(self.home / "Projects/app/cache/scan.csv", 2)
        self.fake_mole(f"{self.home}/Projects/app/cache  # 2MB\n")
        self.assertEqual([x["kind"] for x in self.suggest()["lines"]], ["other"])

    def test_another_program_cannot_call_a_folder_with_work_rebuilt(self) -> None:
        rows = []
        for kind in sorted(KNOWN_KINDS - {"branch", "job", "container", "docker-cache"}):
            for idx, command in enumerate(("", "trash {}", "rm -rf {}")):
                for inner in ("", "inner"):
                    folder = self.home / "work" / f"{kind}-{idx}-{inner}"
                    self.put(folder / inner / "new.py", 1.5)
                    self.git(folder / inner, "init", "-q")
                    rows.append(
                        {"kind": kind, "name": folder.name, "path": str(folder), "size_bytes": MIB,
                         "reinstall": "x", "remove": command.format(folder), "risk": "low",
                         "recommendation": "remove"}
                    )
        rows.append(
            {"kind": "branch", "name": "old branches", "path": rows[0]["path"], "size_bytes": 0,
             "reinstall": "x", "remove": f"git -C {rows[0]['path']} branch -d old", "risk": "low",
             "recommendation": "remove"}
        )
        found = self.suggest("--inventory", str(self.inventory(rows)))
        self.assertEqual([line["names"] for line in found["lines"]], [["old branches"]])

    def test_a_cache_with_a_clone_git_cannot_judge_is_asked_and_goes_when_approved(self) -> None:
        cache = self.home / "Library/Caches/Tool"
        self.put(cache / "checkout/a.txt", 2)
        self.git(cache / "checkout", "init", "-q")
        self.git(cache / "checkout", "add", ".")
        self.git(cache / "checkout", "commit", "-qm", "one")
        self.git(cache / "checkout", "remote", "add", "origin", "https://example.com/tool")
        found = self.suggest()
        (line,) = found["lines"]
        self.assertEqual(line["risk"], "ask")
        self.assertTrue(line["unsure"])
        proc = self.sweep("answer", found["list_id"], "--approve", "1", "--yes")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(cache.exists())

    def test_work_that_appears_after_the_list_keeps_an_approved_folder(self) -> None:
        folder = self.home / "Projects/app/packages"
        self.put(folder / "x", 2)
        rows = [{"kind": "deps", "name": "packages", "path": str(folder), "reinstall": "install",
                 "size_bytes": 1, "risk": "low", "recommendation": "remove"}]
        found = self.suggest("--inventory", str(self.inventory(rows)))
        self.assertEqual(found["lines"][0]["risk"], "safe")
        self.git(folder / "x-src", "init", "-q")
        self.put(folder / "x-src/new.py", 0.1)
        self.age(folder)
        self.sweep("answer", found["list_id"], "--approve", "1", "--yes")
        self.assertTrue(folder.exists())

    def test_a_checkout_with_work_or_a_file_git_ignores_is_not_offered(self) -> None:
        repo = self.home / "Projects/site"
        self.put(repo / "a.txt", 1)
        (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
        self.git(repo, "init", "-q", "-b", "main")
        self.git(repo, "add", ".")
        self.git(repo, "commit", "-qm", "one")
        rows = []
        for name in ("plain", "env", "open"):
            self.git(repo, "worktree", "add", "-q", "-b", name, str(self.home / "wt" / name))
            rows.append(
                {"kind": "worktree", "name": name, "path": str(self.home / "wt" / name),
                 "size_bytes": MIB, "reinstall": "git worktree add", "risk": "low",
                 "remove": f"git worktree remove {name}", "recommendation": "remove"}
            )
        self.put(self.home / "wt/env/.env", 0.001)
        rows[2].update(risk="medium", recommendation="keep")
        found = self.suggest("--inventory", str(self.inventory(rows)))
        self.assertEqual([line["names"] for line in found["lines"]], [["plain"]])

    def test_a_removed_app_with_documents_mail_or_passwords_keeps_them(self) -> None:
        self.app("Editor", "com.acme.editor")
        library = self.home / "Library"
        self.put(library / "Containers/com.gone.notes/Data/Documents/diary.txt", 2)
        self.put(library / "Containers/com.microsoft.Outlook/Data/x", 2)
        self.put(library / "Application Support/com.gone.browser/Default/Login Data", 2)
        self.put(library / "Containers/com.gone.player/Data/x", 2)
        self.put(library / "Containers/com.gone.player/Data/Documents/.DS_Store", 0.001)
        self.age(library)
        self.assertEqual(
            self.paths(self.suggest()), {str(library / "Containers/com.gone.player")}
        )

    def test_logins_and_talks_under_plain_names_keep_their_folder(self) -> None:
        for idx, inner in enumerate(
            ("hosts.yml", "rclone.conf", ".docker/config.json", ".vault-token", "logins.json",
             "api_keys.txt", "parolalar.txt", "\u015e\u0130FRELER.txt", "s\u0327ifre.txt",
             ".claude.json", "sessions/1.jsonl", "projects/-Users-me-x/1.jsonl", "konu\u015fmalar/1",
             "rollout-2026-01-01.jsonl")
        ):
            self.put(self.temp / f"job{idx}" / inner, 0.5)
        self.put(self.temp / "plain/session.jsonl", 2)
        self.assertEqual(self.paths(self.suggest()), {str(self.temp / "plain")})

    def test_unfinished_work_in_the_temp_folder_stays(self) -> None:
        repo = self.temp / "clone"
        repo.mkdir()
        git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run([*git, "init", "-q"], check=True, env=self.env)
        self.put(repo / "a.txt", 2)
        subprocess.run([*git, "add", "."], check=True, env=self.env)
        subprocess.run([*git, "commit", "-qm", "never pushed"], check=True, env=self.env)
        self.put(self.temp / "plain/out.bin", 2)
        self.assertEqual(self.paths(self.suggest()), {str(self.temp / "plain")})

    def test_an_only_copy_and_a_volume_have_no_number(self) -> None:
        self.put(self.home / "backups/2026.tar", 5)
        rows = [
            {"kind": "backup", "name": "2026.tar", "path": str(self.home / "backups/2026.tar"),
             "size_bytes": 5 * MIB, "reinstall": "none; only this copy", "risk": "medium",
             "recommendation": "keep"},
            {"kind": "backup", "name": "no word about it", "path": str(self.home / "backups/2026.tar"),
             "size_bytes": 5 * MIB, "risk": "low", "recommendation": "keep"},
        ]
        found = self.suggest("--inventory", str(self.inventory(rows)))
        self.assertEqual(found["lines"], [])
        self.assertEqual(len(found["left"]), 2)

    def test_a_thing_whose_path_does_not_tell_is_known_by_its_name(self) -> None:
        blob = self.put(self.home / ".models/blobs/sha256-1", 3)
        rows = [
            {"kind": "model", "name": name, "path": path, "size_bytes": 3 * MIB,
             "reinstall": "pull", "remove": command, "risk": "low", "recommendation": "remove"}
            for name, path, command in (
                ("keepme:70b", str(blob), "ollama rm keepme:70b"),
                ("hub.example/team/KeepMe-tuned:q4", "", "ollama rm x1"),
                ("abc123", "", "docker image rm team/keepme-api:1"),
                ("other:7b", "", "ollama rm other:7b"),
            )
        ]
        found = self.suggest("--inventory", str(self.inventory(rows)))
        self.assertEqual([line["names"] for line in found["lines"]], [["other:7b"]])

    def test_what_is_open_or_not_known_to_be_closed_is_not_safe(self) -> None:
        self.build_home()
        brew = self.home / "Library/Caches/Homebrew"
        self.env["FAKE_LSOF_OPEN_PATHS"] = str(brew / "bottle.tar.gz")
        self.assertNotIn(str(brew), self.paths(self.suggest()))
        del self.env["FAKE_LSOF_OPEN_PATHS"]
        self.assertIn(str(brew), self.paths(self.suggest()))
        self.env["FAKE_LSOF_EXIT"] = "1"
        found = self.suggest()
        self.assertTrue(found["lines"])
        self.assertEqual({line["risk"] for line in found["lines"]}, {"ask"})
        self.assertTrue(all(line["unsure"] for line in found["lines"]))

    @unittest.skipIf(os.geteuid() == 0, "root reads every folder")
    def test_a_folder_that_cannot_be_read_whole_is_not_offered(self) -> None:
        library = self.home / "Library"
        self.app("Editor", "com.acme.editor")
        self.put(library / "Caches/Half/seen", 3)
        self.put(library / "Containers/com.gone.notes/Data/x", 3)
        self.put(library / "Caches/Whole/seen", 2)
        self.age(library)
        for locked in (library / "Caches/Half/locked",
                       library / "Containers/com.gone.notes/Data/Documents"):
            locked.mkdir(mode=0o000)
            self.addCleanup(locked.chmod, 0o700)
        found = self.suggest()
        self.assertEqual(self.paths(found), {str(library / "Caches/Whole")})
        reasons = {Path(row["what"]).name: row["reason"] for row in found["left"]}
        self.assertTrue(reasons["Half"].startswith("unsure"), reasons)
        self.assertEqual(reasons["com.gone.notes"], "holds documents")

    def test_a_setting_that_is_not_understood_stops_the_run(self) -> None:
        self.build_home()
        for text in ('never_suggest = "keepme"\n', "never_sugest = ['x']\n", "never_suggest = [\n"):
            self.machine_file.write_text(text, encoding="utf-8")
            for command in (["suggest"], ["answer", "aaaaaaaa", "--approve", "1", "--yes"]):
                proc = self.sweep(*command)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertEqual(proc.stdout, "")

    def test_folders_another_job_cleans_are_left_to_it(self) -> None:
        self.build_home()
        self.write_machine(suggest_handled=["~/Library/Caches/Homebrew"])
        self.assertNotIn(str(self.home / "Library/Caches/Homebrew"), self.paths(self.suggest()))


class TestMole(FakeMacTestCase):
    def test_mole_is_only_ever_read_even_while_an_answer_is_carried_out(self) -> None:
        self.build_home()
        self.write_machine(mole_preview=True)
        self.put(self.home / "Library/Logs/Old/log", 3)
        self.fake_mole(f"=== Logs ===\n{self.home}/Library/Logs/Old  # 3MB\n")
        found = self.suggest()
        number = self.number_of(found, self.home / "Library/Logs/Old")
        proc = self.sweep("answer", found["list_id"], "--approve", str(number), "--yes")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((self.home / "Library/Logs/Old").exists())
        calls = set(self.mo_log.read_text(encoding="utf-8").split("\n")) - {""}
        self.assertEqual(calls, {"clean --dry-run"})
        self.assertFalse(self.mo_ruined.exists())

    def test_without_the_setting_the_preview_is_not_asked_for(self) -> None:
        self.build_home()
        self.put(self.home / "Library/Logs/Old/log", 3)
        self.fake_mole(f"{self.home}/Library/Logs/Old  # 3MB\n")
        self.assertIn(str(self.home / "Library/Logs/Old"), self.paths(self.suggest()))
        self.assertFalse(self.mo_log.exists())

    def test_every_other_command_line_is_refused(self) -> None:
        refused = [
            ["clean"], ["purge"], ["purge", "--yes"], ["purge", "--dry-run"], ["installer"],
            ["installer", "--dry-run"], ["uninstall", "x"], ["uninstall", "--permanent", "x"],
            ["optimize"], ["slim"], ["update"], ["remove"], ["analyze"], ["analyze", "/"], [],
            ["clean", "--dry-run", "--whitelist"], ["clean", "--dry-run=false"], ["clean", "-n"],
            ["--dry-run", "clean"], ["clean", "--dry-run", "--debug"], ["clean", "--help"],
            ["--version"], ["--help"], ["help"], ["analyze", "--json"], ["history"],
        ]
        for args in refused:
            for program in ("mo", "/usr/local/bin/mo"):
                self.assertFalse(is_allowed_argv([program, *args]), args)
        self.assertFalse(is_allowed_argv(["mole", "clean", "--dry-run"]))
        with self.assertRaises(DisallowedCommandError):
            run_readonly(["mo", "clean"])

    def test_works_without_mole_and_with_an_old_list(self) -> None:
        self.build_home()
        self.write_machine(mole_preview=True)
        found = self.suggest()
        self.assertTrue(found["lines"])
        self.assertIn("mole: no preview list, going on without it", found["notes"])
        self.fake_mole(f"{self.home}/stuff  # 3MB\n")
        self.put(self.home / "stuff/x", 3)
        self.set_mtime_age(self.home / ".config/mole/clean-list.txt", 9 - self.clock_days)
        found = self.suggest()
        self.assertIn("mole: the preview list is too old, not used", found["notes"])
        self.assertNotIn(str(self.home / "stuff"), self.paths(found))

    def test_a_path_named_by_mole_and_by_the_tool_counts_once(self) -> None:
        self.build_home()
        brew = self.home / "Library/Caches/Homebrew"
        self.fake_mole(f"{brew}  # 6MB\n{brew}/bottle.tar.gz  # 6MB\n")
        shown = [m["path"] for line in self.suggest()["lines"] for m in line["members"]]
        self.assertEqual(shown.count(str(brew)), 1)
        self.assertNotIn(str(brew / "bottle.tar.gz"), shown)

    def test_what_only_mole_calls_cleanable_is_asked_about(self) -> None:
        self.put(self.home / "Library/Application Support/Thing/Cache/x", 3)
        self.put(self.home / "stuff/x", 3)
        self.fake_mole("~/Library/Application Support/Thing/Cache  # 3MB\n~/stuff  # 3MB\n")
        found = self.suggest()
        self.assertEqual(len(self.paths(found)), 2)
        self.assertEqual({line["risk"] for line in found["lines"]}, {"ask"})

    def test_a_link_is_never_offered(self) -> None:
        self.put(self.home / "stuff/x", 3)
        (self.home / "short").symlink_to(self.home / "stuff")
        self.fake_mole("~/short  # 3MB\n")
        found = self.suggest()
        self.assertEqual(found["lines"], [])
        self.assertIn("a link", [row["reason"] for row in found["left"]])

    def test_reading_the_preview(self) -> None:
        home = Path("/Users/x")
        rows = parse_preview(
            "# Mole Cleanup Preview\n#\n=== User essentials ===\n"
            "/Users/x/Library/Caches/a b  # 1.2GB\n~/Library/Logs/*  # 3 items, 23MB\n"
            "\x1b[32m/Users/x/.cache/c\x1b[0m\t4 KB\nrelative/path  # 1GB\n/a/../etc  # 1GB\n"
            "# Potential cleanup: 9GB\n",
            home=home,
        )
        self.assertEqual(
            [(r.path, r.section, r.size_bytes) for r in rows],
            [
                ("/Users/x/Library/Caches/a b", "User essentials", 1_200_000_000),
                ("/Users/x/Library/Logs/*", "User essentials", 23_000_000),
                ("/Users/x/.cache/c", "User essentials", 4_000),
            ],
        )
        self.assertIsNone(parse_size("no size"))


class TestInventory(FakeMacTestCase):
    def test_a_trash_command_that_names_files_does_not_move_their_folder(self) -> None:
        folder = self.home / "work"
        for name in ("a.bak", "b.bak", "real.txt"):
            self.put(folder / name, 2)
        rows = [
            {"kind": "backup", "name": "2 small copies", "path": str(folder), "size_bytes": 4 * MIB,
             "reinstall": "the originals are there", "risk": "low", "recommendation": "remove",
             "remove": f"~/bin/trash.sh 'old copies' '{folder}/a.bak' '{folder}/b.bak'"},
        ]
        found = self.suggest("--inventory", str(self.inventory(rows)))
        self.assertEqual(self.paths(found), {str(folder / "a.bak"), str(folder / "b.bak")})
        self.sweep("answer", found["list_id"], "--approve", "1", "--yes")
        self.assertEqual([p.name for p in folder.iterdir()], ["real.txt"])

    def test_things_with_their_own_command_are_named_not_run(self) -> None:
        cellar = self.home / "Cellar/tool"
        self.put(cellar / "bin/tool", 3)
        rows = [
            {"kind": "brew", "name": "tool", "path": str(cellar), "size_bytes": 3 * MIB,
             "reinstall": "brew install tool", "remove": "brew uninstall tool", "risk": "medium",
             "recommendation": "remove", "last_used": "2026-08-01T00:00:00Z"},
        ]
        self.write_machine(suggest_inventory_kinds={"brew": "tool"})
        found = self.suggest("--inventory", str(self.inventory(rows)))
        line = found["lines"][0]
        self.assertEqual((line["kind"], line["risk"]), ("tool", "ask"))
        self.assertEqual(line["commands"], ["brew uninstall tool"])
        text = self.sweep("suggest", "--lang", "tr").stdout
        self.assertIn("geri alınmaz", text)
        proc = self.sweep("answer", found["list_id"], "--approve", "1", "--yes")
        self.assertIn("brew uninstall tool", proc.stdout)
        self.assertTrue((cellar / "bin/tool").exists())

    def test_an_old_or_broken_inventory_is_left_out_with_a_note(self) -> None:
        self.build_home()
        rows = [{"kind": "other", "name": "x", "path": str(self.home / "work"), "reinstall": "a"}]
        self.put(self.home / "work/x", 3)
        for path in (self.inventory(rows, days_old=30), self.tmp / "missing.json"):
            found = self.suggest("--inventory", str(path))
            self.assertTrue(any("not used" in note for note in found["notes"]))
            self.assertNotIn(str(self.home / "work"), self.paths(found))
            self.assertTrue(found["lines"])

    def test_branches_of_a_repository_never_become_the_repository(self) -> None:
        repo = self.home / "Projects/site"
        self.put(repo / ".git/HEAD", 1)
        row = {"kind": "branch", "name": "site: 3 branches", "path": str(repo), "size_bytes": 0,
               "reinstall": "git branch", "risk": "low", "recommendation": "remove"}
        found = self.suggest("--inventory", str(self.inventory([row])))
        self.assertEqual(found["lines"], [])
        found = self.suggest(
            "--inventory", str(self.inventory([{**row, "remove": "git branch -d a b c"}]))
        )
        self.assertEqual(self.paths(found), set())
        self.assertEqual(found["lines"][0]["commands"], ["git branch -d a b c"])


class TestAnswer(FakeMacTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.build_home()
        self.found = self.suggest()
        self.brew = self.home / "Library/Caches/Homebrew"

    def answer(self, *args: str, **kw: float) -> subprocess.CompletedProcess[str]:
        return self.sweep("answer", str(self.found["list_id"]), *args, **kw)

    def test_only_the_named_lines_move_and_they_can_come_back(self) -> None:
        picks = [self.number_of(self.found, p) for p in (self.brew, self.temp / "job-1")]
        everything = self.paths(self.found)
        gone = {
            m["path"] for line in self.found["lines"] if line["number"] in picks for m in line["members"]
        }
        proc = self.answer("--approve", f"{picks[0]}, {picks[1]}", "--yes", "--lang", "tr")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual({p for p in everything if not os.path.lexists(p)}, gone)
        self.assertEqual((self.bin_trash / "Homebrew/bottle.tar.gz").stat().st_size, 6 * MIB)
        self.assertIn("Çöp'e taşındı", proc.stdout)

    def test_without_yes_nothing_moves_and_nothing_is_remembered(self) -> None:
        proc = self.answer("--approve", "1", "--decline", "2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Nothing was moved", proc.stdout)
        self.assertTrue(all(os.path.lexists(p) for p in self.paths(self.found)))
        self.assertEqual(self.suggest()["list_id"], self.found["list_id"])

    def test_an_answer_to_another_list_does_nothing(self) -> None:
        self.put(self.home / "Library/Caches/New/x", 20)
        newer = self.suggest()
        self.assertNotEqual(newer["list_id"], self.found["list_id"])
        proc = self.answer("--approve", "1", "--yes")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ask again", proc.stderr)
        self.assertTrue(all(os.path.lexists(p) for p in self.paths(newer)))

    def test_an_answer_expires(self) -> None:
        proc = self.answer("--approve", "1", "--yes", clock_days=self.clock_days + 8)
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(all(os.path.lexists(p) for p in self.paths(self.found)))

    def test_a_list_changed_on_disk_takes_no_answer(self) -> None:
        current = self.state_dir / "suggestions" / "current.json"
        data = json.loads(current.read_text(encoding="utf-8"))
        data["lines"][0]["members"][0]["path"] = str(self.home / "Library/Application Support/com.acme.editor")
        current.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(self.answer("--approve", "1", "--yes").returncode, 1)
        self.assertFalse(self.bin_trash.exists())

    def test_what_changed_since_the_list_stays(self) -> None:
        job = self.temp / "job-1"
        number = self.number_of(self.found, job)
        self.put(job / "new-result", 1, age_days=-self.clock_days - 1)
        proc = self.answer("--approve", str(number), "--yes")
        self.assertEqual(proc.returncode, 4)
        self.assertTrue((job / "new-result").exists())
        self.assertFalse((self.temp / "job-2").exists())

    def test_a_different_folder_under_the_same_name_stays(self) -> None:
        number = self.number_of(self.found, self.brew)
        self.brew.rename(self.home / "moved-by-user")
        self.put(self.brew / "x", 1)
        proc = self.answer("--approve", str(number), "--yes")
        self.assertEqual(proc.returncode, 4)
        self.assertTrue((self.brew / "x").exists())

    def test_a_link_put_in_its_place_is_not_followed(self) -> None:
        number = self.number_of(self.found, self.brew)
        target = self.home / "work"
        self.brew.rename(target)
        self.brew.symlink_to(target)
        self.assertEqual(self.answer("--approve", str(number), "--yes").returncode, 4)
        self.assertTrue((target / "bottle.tar.gz").exists())

    def test_what_is_in_use_or_became_forbidden_stays(self) -> None:
        number = self.number_of(self.found, self.brew)
        self.env["FAKE_LSOF_OPEN_PATHS"] = str(self.brew / "bottle.tar.gz")
        self.assertEqual(self.answer("--approve", str(number), "--yes").returncode, 4)
        self.env["FAKE_LSOF_OPEN_PATHS"] = ""
        self.env["FAKE_LSOF_EXIT"] = "1"
        self.assertEqual(self.answer("--approve", str(number), "--yes").returncode, 4)
        self.env["FAKE_LSOF_EXIT"] = "0"
        self.write_machine(never_suggest=["Homebrew"])
        self.assertEqual(self.answer("--approve", str(number), "--yes").returncode, 4)
        self.assertTrue(self.brew.exists())

    def test_a_key_written_into_a_folder_after_the_list_keeps_it(self) -> None:
        job = self.temp / "job-1"
        key = self.put(job / "id_rsa", 0.001)
        self.assertTrue(key.exists())
        number = self.number_of(self.found, job)
        # The clock of the answer is later than the change, so only the look inside can stop it.
        self.answer("--approve", str(number), "--yes")
        self.assertTrue(job.exists())

    def test_a_refused_line_does_not_come_back_until_it_is_allowed(self) -> None:
        number = self.number_of(self.found, self.brew)
        low = self.found["lines"][-1]["number"]
        proc = self.answer("--decline", f"{number}, {low}", "--yes", "--lang", "tr")
        self.assertIn("Bir daha önerilmeyecek", proc.stdout)
        self.assertTrue(self.brew.exists())
        shown = self.paths(self.suggest())
        self.assertNotIn(str(self.brew), shown)
        self.assertNotIn(str(self.home / "Library/Caches/Tiny"), shown)
        self.assertIn(str(self.temp / "job-1"), shown)
        self.assertEqual(self.sweep("answer", "--allow-again", "Homebrew").returncode, 0)
        self.assertIn(str(self.brew), self.paths(self.suggest()))

    def test_a_path_refused_in_a_combined_line_stays_refused_under_another_name(self) -> None:
        tiny = self.home / "Library/Caches/Tiny"
        low = self.found["lines"][-1]
        self.assertIn(str(tiny), [m["path"] for m in low["members"]])
        self.answer("--decline", str(low["number"]), "--yes")
        self.put(tiny / "more", 3)
        file = self.inventory([{"kind": "app", "name": "Other name", "path": str(tiny),
                                "size_bytes": 1, "reinstall": "", "remove": "",
                                "risk": "low", "recommendation": "remove"}])
        # Without the finder's own row only the path can tell that it is the same thing.
        self.write_machine(suggest_inventories=[str(file)])
        self.assertNotIn(str(tiny), self.paths(self.suggest()))

    def test_a_refused_folder_does_not_come_back_with_its_neighbours(self) -> None:
        for folder in (self.temp / "job-1", self.temp / "job-2"):
            folder.rename(self.home / folder.name)
        precious = self.temp / "precious"
        self.put(precious / "out.bin", 3)
        self.found = self.suggest()
        self.answer("--decline", str(self.number_of(self.found, precious)), "--yes")
        self.put(self.temp / "later/out.bin", 3)
        self.found = self.suggest()
        self.assertNotIn(str(precious), self.paths(self.found))
        self.answer("--approve", str(self.number_of(self.found, self.temp / "later")), "--yes")
        self.assertTrue(precious.exists())
        self.assertFalse((self.temp / "later").exists())

    def test_nothing_around_or_inside_a_refused_folder_is_offered(self) -> None:
        folder = self.home / "work/data"
        self.put(folder / "part/x", 3)

        def offer(path: Path) -> list[dict[str, object]]:
            row = {"kind": "other", "name": path.name, "path": str(path), "reinstall": "a",
                   "size_bytes": 1, "risk": "low", "recommendation": "remove"}
            self.found = self.suggest("--inventory", str(self.inventory([row])))
            return [x for x in self.found["lines"] if x["kind"] == "other"]

        number = offer(folder)[0]["number"]
        self.answer("--decline", str(number), "--yes")
        (self.home / "other-way").symlink_to(folder.parent)
        for path in (folder, folder.parent, folder / "part", self.home / "other-way/data"):
            self.assertEqual(offer(path), [], path)
        self.assertEqual(self.sweep("answer", "--allow-again", str(folder)).returncode, 0)
        self.assertTrue(offer(folder.parent))
        # Refused by its other name, it stays away under its real one.
        number = offer(self.home / "other-way/data")[0]["number"]
        self.answer("--decline", str(number), "--yes")
        self.assertEqual(offer(folder), [])

    def _offered(self, path: Path) -> list[dict[str, object]]:
        """Lines for one folder that an inventory names."""
        row = {"kind": "other", "name": "row", "path": str(path), "reinstall": "a",
               "size_bytes": 1, "risk": "low", "recommendation": "remove"}
        self.found = self.suggest("--inventory", str(self.inventory([row])))
        return [x for x in self.found["lines"] if x["kind"] == "other"]

    def test_a_folder_of_a_refused_group_is_not_offered_alone_by_another_source(self) -> None:
        group = next(x for x in self.found["lines"] if x["key"] == "merge:temp")
        job = self.temp / "job-1"
        self.assertEqual({m["path"] for m in group["members"]}, {str(job), str(self.temp / "job-2")})
        self.answer("--decline", str(group["number"]), "--yes")
        self.assertEqual(self._offered(job), [])

    def test_a_kept_folder_is_the_same_one_under_every_spelling_a_mac_accepts(self) -> None:
        folder = self.home / "Work" / unicodedata.normalize("NFC", "Önbellek Şeyi")
        self.put(folder / "part/x", 3)
        tail = str(folder)[len(str(self.home)) :]
        spellings = [
            str(self.home) + other
            for other in (tail.lower(), tail.upper(), unicodedata.normalize("NFD", tail))
        ]
        self.assertTrue(self._offered(folder))
        self.answer("--decline", str(self.number_of(self.found, folder)), "--yes")
        for spelled in spellings:
            with self.subTest(refused=spelled):
                file = self.state_dir / "suggestions" / "declined.jsonl"
                file.write_text(
                    json.dumps({"key": f"path:{spelled}", "name": "row"}) + "\n", encoding="utf-8"
                )
                for path in (folder, folder.parent, folder / "part"):
                    self.assertEqual(self._offered(path), [], path)
                file.unlink()
        for spelled in spellings:
            with self.subTest(protected=spelled):
                self.write_machine(protected=[spelled])
                for path in (folder, folder.parent, folder / "part"):
                    self.assertEqual(self._offered(path), [], path)
        self.write_machine(protected=[])
        self.assertTrue(self._offered(folder))

    def test_on_a_mac_an_exclude_entry_holds_for_both_unicode_forms(self) -> None:
        with mock.patch("sys.platform", "darwin"):
            for line in ("Önbellek", "~/Work/Önbellek", "Önb*"):
                listed = parse_exclude_lines([line], home=self.home)
                for form in ("NFC", "NFD"):
                    name = unicodedata.normalize(form, "ÖNBELLEK")
                    self.assertTrue(listed.matches(self.home / "work" / name / "part"), (line, form))
                    self.assertFalse(listed.matches(self.home / "work" / "Onbel"), (line, form))

    def test_a_disk_that_ignores_case_brings_no_refused_folder_back(self) -> None:
        folder = self.home / "Work" / unicodedata.normalize("NFC", "Önbellek Şeyi")
        self.put(folder / "part/x", 3)
        other = self.home / "WORK" / unicodedata.normalize("NFD", "önbellek şeyi")
        if not other.exists():
            self.skipTest("this disk tells the two names apart")
        self._offered(folder)
        self.answer("--decline", str(self.number_of(self.found, folder)), "--yes")
        for path in (other, other.parent, other / "PART"):
            self.assertEqual(self._offered(path), [], path)
        self.assertEqual(self.sweep("answer", "--allow-again", str(folder)).returncode, 0)
        self.assertTrue(self._offered(other))
        self.write_machine(never_suggest=["~/Work/Önbellek Şeyi"])
        for path in (other, other / "PART"):
            self.assertEqual(self._offered(path), [], path)

    def test_a_command_is_only_named_while_its_thing_is_as_it_was(self) -> None:
        rows = []
        for name in ("one", "two"):
            self.put(self.home / "Cellar" / name / "bin", 0.6)
            rows.append(
                {"kind": "tool", "name": name, "path": str(self.home / "Cellar" / name),
                 "size_bytes": 1, "reinstall": f"brew install {name}", "risk": "medium",
                 "remove": f"brew uninstall {name}", "recommendation": "remove"}
            )
        self.found = self.suggest("--inventory", str(self.inventory(rows)))
        number = self.number_of(self.found, self.home / "Cellar/one")
        self.env["FAKE_LSOF_OPEN_PATHS"] = str(self.home / "Cellar/one/bin")
        proc = self.answer("--approve", str(number), "--yes")
        self.assertEqual(proc.returncode, 4)
        self.assertNotIn("brew uninstall one", proc.stdout)
        self.assertIn("brew uninstall two", proc.stdout)

    def test_commands_that_no_path_belongs_to_wait_with_the_one_in_use(self) -> None:
        self.put(self.home / "models/one", 0.6)
        rows = [
            {"kind": "model", "name": name, "size_bytes": 1, "reinstall": f"tool pull {name}",
             "risk": "medium", "remove": f"tool rm {name}", "recommendation": "remove"}
            for name in ("one", "two")
        ]
        rows[0]["path"] = str(self.home / "models/one")
        self.found = self.suggest("--inventory", str(self.inventory(rows)))
        number = self.number_of(self.found, self.home / "models/one")
        self.env["FAKE_LSOF_OPEN_PATHS"] = rows[0]["path"]
        proc = self.answer("--approve", str(number), "--yes")
        self.assertEqual((proc.returncode, proc.stderr), (4, ""))
        self.assertNotIn("tool rm", proc.stdout)

    def test_a_refusal_that_cannot_be_read_stops_the_run(self) -> None:
        self.answer("--decline", "1", "--yes")
        file = self.state_dir / "suggestions" / "declined.jsonl"
        file.write_text(file.read_text(encoding="utf-8") + "{broken\n", encoding="utf-8")
        self.assertEqual(self.sweep("suggest", "--new").returncode, 2)

    def test_unclear_answers_do_nothing(self) -> None:
        for args in (
            ["--approve", "all", "--yes"],
            ["--approve", "1 but not 2", "--yes"],
            ["--approve", "99", "--yes"],
            ["--approve", "0", "--yes"],
            ["--approve", "1", "--decline", "1", "--yes"],
            ["--yes"],
        ):
            self.assertEqual(self.answer(*args).returncode, 1, args)
        self.assertFalse(self.bin_trash.exists())

    def test_a_mover_that_fails_is_reported_and_the_path_stays(self) -> None:
        helpers._write_executable(self.bin_dir / "to-bin", "#!/bin/sh\necho no >&2\nexit 1\n")
        number = self.number_of(self.found, self.brew)
        proc = self.answer("--approve", str(number), "--yes")
        self.assertEqual(proc.returncode, 4)
        self.assertIn("not moved: no", proc.stdout)
        self.assertTrue(self.brew.exists())

    def test_no_mover_or_a_deleting_one_moves_nothing(self) -> None:
        for command in (["/bin/rm", "-rf"], ["/usr/bin/sudo", "x"], ["trash"], []):
            self.settings.pop("trash_cmd", None)
            self.write_machine(**({"trash_cmd": command} if command else {}))
            self.assertEqual(self.answer("--approve", "1", "--yes").returncode, 1, command)
        self.assertTrue(all(os.path.lexists(p) for p in self.paths(self.found)))

    def test_the_same_approval_does_not_move_a_new_folder_later(self) -> None:
        number = str(self.number_of(self.found, self.brew))
        self.assertEqual(self.answer("--approve", number, "--yes").returncode, 0)
        self.put(self.brew / "again", 1)
        self.assertEqual(self.answer("--approve", number, "--yes").returncode, 4)
        self.assertTrue((self.brew / "again").exists())


class TestParts(unittest.TestCase):
    def test_picks(self) -> None:
        known = range(1, 8)
        for text, wanted in {
            "1, 3, 5": [1, 3, 5],
            "1,3 5": [1, 3, 5],
            "1 ve 3": [1, 3],
            "2-4; 7.": [2, 3, 4, 7],
            "3, 3": [3],
            "": [],
        }.items():
            self.assertEqual(parse_picks(text, known), wanted)
        for text in ("1.5", "-1", "4-2", "8", "hepsi", "1, x", "1 3 hayır"):
            with self.assertRaises(AnswerError, msg=text):
                parse_picks(text, known)

    def test_every_kind_has_words_in_both_languages(self) -> None:
        for table in (_EN, _TR):
            self.assertEqual(set(table), set(KNOWN_KINDS))
            for text in table.values():
                self.assertIsInstance(text, KindText)
                for form in (text.one, text.many):
                    form.format(name="x", n=2, some="x, y")

    def test_secret_names(self) -> None:
        for name in (".env", ".env.local", "id_rsa", "server.key", "x.P12", "token", ".netrc",
                     "service-account-prod.json", "Credentials.json", "auth.json"):
            self.assertTrue(is_secret_name(name), name)
        for name in ("tokenizer.json", "special_tokens_map.json", "added_tokens.json",
                     ".env.example", "keyboard.png", "monkey", "environment.yml", "cacert.pem"):
            self.assertFalse(is_secret_name(name), name)

    def test_guard_knows_wide_folders_and_other_spellings(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            home = Path(os.path.realpath(raw)) / "home"
            (home / "Projects").mkdir(parents=True)
            guard = NeverGuard(home=home, state_dir=home / "state")
            for path in ("/", "/Applications", "/Users", str(home.parent), str(home), "relative",
                         "/Library/x", "/System/x", f"{home}/library/keychains/x",
                         f"{str(home).upper()}/DOCUMENTS/x",
                         f"{home}/Projects/../.ssh/x", f"{home}/state"):
                self.assertIsNotNone(guard.reason(path), path)
            listed = parse_exclude_lines(["~/Projects/a/keep"], home=home)
            owner = NeverGuard(home=home, state_dir=home / "state", exclude=listed)
            for path in ("Projects/a", "Projects/a/keep", "Projects/a/keep/b"):
                self.assertIsNotNone(owner.reason(home / path), path)
            self.assertIsNone(owner.reason(home / "Projects/ab"))
            link = home / "link"
            link.symlink_to(home / ".ssh")
            self.assertIsNotNone(guard.reason(link))
            for path in (f"{home}/Projects/mail/node_modules", f"{home}/Library/Caches/com.openai.chat",
                         "/Applications/Some.app", f"{home}/Projects/x/.claude/worktrees/y"):
                self.assertIsNone(guard.reason(path), path)

    def test_a_saved_list_must_match_its_id(self) -> None:
        empty = SuggestionList(made_at=1.0, lines=[]).to_dict()
        with self.assertRaises(ValueError):
            SuggestionList.from_dict({**empty, "list_id": "12345678"})

    def test_mover_rules(self) -> None:
        for argv in ([], ["trash"], ["/bin/rm"], ["/bin/sh", "-c", "x"], ["/x/../rm"], ["/x/mo", "clean"]):
            self.assertFalse(is_allowed_mover(argv), argv)
        with self.assertRaises(DisallowedCommandError):
            run_mover(["/usr/bin/true"], ["relative"], timeout=5)


class TestRealSize(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="sweepsmith-size-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.dir)], check=False)

    def test_hard_links_count_only_when_the_last_one_goes(self) -> None:
        one = self.dir / "a" / "x"
        one.parent.mkdir()
        one.write_bytes(os.urandom(MIB))
        (self.dir / "b").mkdir()
        os.link(one, self.dir / "b" / "x")
        alone = measure([str(self.dir / "a")])
        self.assertEqual((alone.frees, alone.shared), (0, alone.total))
        both = measure([str(self.dir / "a"), str(self.dir / "b")])
        self.assertGreaterEqual(both.frees, MIB)
        self.assertEqual(both.shared, 0)

    def test_clones_count_only_when_the_last_one_goes(self) -> None:
        for name in ("a", "b", "c"):
            (self.dir / name).write_bytes(os.urandom(MIB))

        def told(path: str) -> CloneInfo:
            return CloneInfo(private_bytes=4096, clone_id=7, refs=3)

        size = os.lstat(self.dir / "a").st_blocks * 512
        two = measure([str(self.dir / "a"), str(self.dir / "b")], clone_lookup=told)
        self.assertEqual((two.frees, two.total), (8192, 2 * size))
        three = measure([str(self.dir / n) for n in "abc"], clone_lookup=told)
        self.assertEqual(three.frees, 3 * 4096 + size - 4096)

    @unittest.skipUnless(sys.platform == "darwin", "needs APFS")
    def test_a_real_apfs_clone_frees_nothing(self) -> None:
        first = self.dir / "first"
        first.write_bytes(os.urandom(8 * MIB))
        os.sync()
        subprocess.run(["cp", "-c", str(first), str(self.dir / "second")], check=True)
        os.sync()
        one = measure([str(self.dir / "second")])
        self.assertLess(one.frees, MIB)
        self.assertGreater(one.shared, 7 * MIB)
        both = measure([str(first), str(self.dir / "second")])
        self.assertGreater(both.frees, 7 * MIB)
        self.assertLess(both.frees, 9 * MIB)

    def test_a_missing_path_or_a_time_limit_is_a_problem_not_a_zero(self) -> None:
        self.assertFalse(measure([str(self.dir / "nope")]).complete)
        for idx in range(2100):
            (self.dir / str(idx)).touch()
        late = measure([str(self.dir)], deadline=0.0)
        self.assertFalse(late.complete)
        self.assertTrue(late.stopped_at)


if __name__ == "__main__":
    unittest.main()
