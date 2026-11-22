"""Tests for --exclude-file: parsing, scanner behaviour, and the CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith import cli
from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.exclude import (
    EXCLUDED_REASON,
    ExcludeFileError,
    load_exclude_file,
    parse_exclude_lines,
)
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import (
    ActionKind,
    ActionSpec,
    Cls,
    Item,
    ScanContext,
    Verdict,
)
from sweepsmith.providers.fs import FsProvider
from sweepsmith.rules import load_default_rules


class ExcludeParseTests(unittest.TestCase):
    HOME = Path("/home/tester")

    def test_name_prefix_path_comments_and_blank_lines(self) -> None:
        ex = parse_exclude_lines(
            [
                "# a comment",
                "",
                "   ",
                "keepme",
                "scratch-*",
                "~/private/area",
                "/data/vault*",
            ],
            home=self.HOME,
        )
        self.assertTrue(ex.matches("/x/y/keepme"))
        self.assertTrue(ex.matches("/x/keepme/inner/file"))
        self.assertFalse(ex.matches("/x/keepme2"))
        self.assertTrue(ex.matches("/x/scratch-2024"))
        self.assertFalse(ex.matches("/x/other"))
        self.assertTrue(ex.matches("/home/tester/private/area"))
        self.assertTrue(ex.matches("/home/tester/private/area/deep"))
        self.assertFalse(ex.matches("/home/tester/private/areas"))
        self.assertTrue(ex.matches("/data/vault-old/x"))
        self.assertTrue(ex.matches("/data/vault"))
        self.assertFalse(ex.matches("/data/other"))

    def test_empty_list_is_falsy(self) -> None:
        self.assertFalse(parse_exclude_lines(["# only comments", ""], home=self.HOME))

    def test_missing_file_is_an_error(self) -> None:
        with self.assertRaises(ExcludeFileError):
            load_exclude_file(self.HOME / "no" / "such" / "file", home=self.HOME)


class ExcludeScanTests(helpers.SandboxTestCase):
    def _make_projects(self) -> tuple[Path, Path, Path]:
        root = self.work_dir / "ex"
        paths = []
        for name in ("alpha", "vault-old", "plain"):
            proj = root / name
            self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
            self.write_sized_file(proj / "target" / "debug" / "a.rlib", 256, age_days=10)
            self.set_tree_age(proj, 10)
            paths.append(proj)
        return root, paths[0], paths[1]

    def _ctx(self, root: Path, exclude, runner=None) -> ScanContext:
        loaded = load_default_rules()
        runner = runner or helpers.CountingRunner(timeout=30.0, env=self.env)
        return ScanContext(
            roots=(root,),
            rules=loaded.rules,
            machine=MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner, home=self.home, roots=(root,)),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
            exclude=exclude,
        )

    def test_excluded_folder_is_keep_not_candidate_and_not_descended_or_sized(self) -> None:
        root, alpha, vault = self._make_projects()
        ex = parse_exclude_lines(["alpha", "vault-*"], home=self.home)
        runner = helpers.CountingRunner(timeout=30.0, env=self.env)
        items = scan_all(self._ctx(root, ex, runner), providers=[FsProvider()])
        by_path = {it.path: it for it in items}

        for excluded in (alpha, vault):
            it = by_path[str(excluded)]
            self.assertEqual(it.verdict, Verdict.KEEP)
            self.assertEqual(it.reason, EXCLUDED_REASON)
            self.assertIn("excluded", it.verdict_label)
            self.assertEqual(it.size_bytes, 0)
            self.assertEqual(it.action.kind, ActionKind.REPORT)
            self.assertNotIn(str(excluded / "target"), by_path)

        cands = [it for it in items if it.verdict == Verdict.CANDIDATE]
        self.assertEqual([it.path for it in cands], [str(root / "plain" / "target")])
        # Only the one non-excluded candidate was sized.
        self.assertEqual(runner.du_calls, 1)

    def test_scan_all_demotes_other_providers_items_under_excluded_paths(self) -> None:
        root = self.work_dir / "other"
        root.mkdir()
        target = root / "secret" / "thing"

        class Fake:
            name = "fake"

            def scan(self, ctx):
                return [
                    Item(
                        id="x",
                        provider="fake",
                        kind="build",
                        path=str(target),
                        size_bytes=10,
                        age_days=9.0,
                        owner=None,
                        cls=Cls.REGENERABLE,
                        verdict=Verdict.CANDIDATE,
                        reason="stale",
                        action=ActionSpec(ActionKind.RMTREE),
                        undo="",
                    )
                ]

        ex = parse_exclude_lines(["secret"], home=self.home)
        items = scan_all(self._ctx(root, ex), providers=[Fake()])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].verdict, Verdict.KEEP)
        self.assertEqual(items[0].reason, EXCLUDED_REASON)
        self.assertEqual(items[0].action.kind, ActionKind.REPORT)

    def _invoke(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_scan_and_plan_honour_the_file_and_missing_file_exits_2(self) -> None:
        root, alpha, _ = self._make_projects()
        ex_file = self.tmp / "deny.txt"
        ex_file.write_text("# synthetic\nalpha\n\nvault-*\n", encoding="utf-8")
        common = ["--root", str(root), "--home", str(self.home), "--state-dir", str(self.state_dir)]

        rc, out, err = self._invoke(["scan", *common, "--json", "--exclude-file", str(ex_file)])
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        by_path = {it["path"]: it for it in payload["items"]}
        self.assertEqual(by_path[str(alpha)]["verdict"], "keep")
        self.assertEqual(by_path[str(alpha)]["reason"], EXCLUDED_REASON)
        cands = [it["path"] for it in payload["items"] if it["verdict"] == "candidate"]
        self.assertEqual(cands, [str(root / "plain" / "target")])

        rc, out, err = self._invoke(["plan", *common, "--json", "--exclude-file", str(ex_file)])
        self.assertEqual(rc, 0, err)
        self.assertNotIn(str(alpha), out)

        rc, out, err = self._invoke(
            ["scan", *common, "--exclude-file", str(self.tmp / "missing.txt")]
        )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("cannot read exclude file", err)


if __name__ == "__main__":
    unittest.main()
