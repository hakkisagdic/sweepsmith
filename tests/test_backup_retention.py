"""Tests for the backup-retention rule pack and the `keep` rule field."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import unittest
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.cli import main as cli_main
from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ScanContext, Verdict
from sweepsmith.providers.fs import FsProvider, backup_source_name
from sweepsmith.rules import load_rules_text, resolve_rules
from sweepsmith.run import Runner

REPO_ROOT = Path(__file__).resolve().parent.parent
PACK = REPO_ROOT / "src" / "sweepsmith" / "rules" / "backup-retention.toml"
# Bytes of a backup that is not a database. Kept inline: a tracked *.db file trips name-based secret guards.
CORRUPT_DB_BYTES = b"this is not a sqlite database\n"
# 2026-06-15 12:00:00 UTC (a Monday); noon keeps day buckets stable.
FIXED_NOW = 1781524800.0
DAY = 86400.0


class TestBackupRetention(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.now = FIXED_NOW
        self.root = self.work_dir / "backups"
        self.root.mkdir()

    def _file(self, rel: str, age_days: float, data: bytes = b"data") -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.set_mtime_age(path, age_days)
        return path

    def _sqlite(self, rel: str, age_days: float) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE t (x)")
        conn.execute("INSERT INTO t VALUES (1)")
        conn.commit()
        conn.close()
        self.set_mtime_age(path, age_days)
        return path

    def _scan(self, *, machine: MachineConfig | None = None, rules_text: str | None = None):
        if rules_text is None:
            res = resolve_rules("backup-retention")
        else:
            res = load_rules_text(rules_text)
        self.assertEqual(res.errors, ())
        runner = Runner(timeout=60.0, env=self.env)
        warnings: list[str] = []
        ctx = ScanContext(
            roots=(self.root,),
            rules=res.rules,
            machine=machine if machine is not None else MachineConfig(backup_roots=(self.root,)),
            runner=runner,
            inuse=InUseChecker(runner),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
            warnings=warnings,
        )
        items = scan_all(ctx, providers=[FsProvider()])
        return {i.path: i for i in items}, warnings

    def _candidates(self, items) -> set[str]:
        return {p for p, i in items.items() if i.verdict == Verdict.CANDIDATE}

    # K1
    def test_k1_newest_bak_never_candidate(self) -> None:
        copies = {age: self._file(f"cfg.json.bak-{age}", age) for age in (1, 10, 15, 20)}
        items, _ = self._scan()
        self.assertEqual(
            self._candidates(items), {str(copies[15]), str(copies[20])}
        )
        self.assertEqual(items[str(copies[1])].verdict, Verdict.KEEP)
        self.assertIn("newest", items[str(copies[1])].reason)
        self.assertEqual(items[str(copies[15])].action.kind, "report")

    def test_k1_only_copy_is_never_candidate_even_when_old(self) -> None:
        only = self._file("a.orig", 400)
        items, _ = self._scan()
        self.assertEqual(self._candidates(items), set())
        self.assertEqual(items[str(only)].verdict, Verdict.KEEP)

    def test_groups_are_per_folder_and_per_source(self) -> None:
        a_new = self._file("x/a.bak", 20)
        a_old = self._file("x/a.bak.1", 30)
        b_only = self._file("y/a.bak", 40)
        c_only = self._file("x/c.bak", 40)
        items, _ = self._scan()
        self.assertEqual(self._candidates(items), {str(a_old)})
        for p in (a_new, b_only, c_only):
            self.assertEqual(items[str(p)].verdict, Verdict.KEEP)

    def test_source_name_parsing(self) -> None:
        cases = {
            "app.db.bak": "app.db",
            "app.db.bak-20260101": "app.db",
            "app.db.bak.3": "app.db",
            "notes.txt.orig": "notes.txt",
            "app-20261101.db": "app.db",
            "dump-20261101-120102.sql.gz": "dump.sql.gz",
            "app-20261101.db.bak": "app.db",
            "app.db": None,
            "report.backup": None,
            "plain.txt": None,
        }
        for name, want in cases.items():
            self.assertEqual(backup_source_name(name), want, name)

    def test_unknown_group_is_kept(self) -> None:
        live = self._sqlite("live.db", 100)
        items, _ = self._scan()
        self.assertEqual(items[str(live)].verdict, Verdict.KEEP)
        self.assertIn("unknown", items[str(live)].reason)

    # K2
    def test_k2_daily_and_weekly_dumps(self) -> None:
        dumps = {}
        for age in range(40):
            dumps[age] = self._sqlite(f"app-{age:04d}.db", age)
        # make names carry a date stamp so they group as one source
        for age, path in list(dumps.items()):
            stamp = f"app-2026{age:04d}.db"
            target = path.with_name(stamp)
            path.rename(target)
            os.utime(target, (FIXED_NOW - age * DAY,) * 2)
            dumps[age] = target
        items, _ = self._scan()
        cands = self._candidates(items)

        def week(age: int) -> tuple[int, int]:
            from datetime import datetime, timezone

            return datetime.fromtimestamp(FIXED_NOW - age * DAY, timezone.utc).isocalendar()[:2]

        expected_keep = set(range(7))
        seen_weeks: list = []
        for age in range(40):
            wk = week(age)
            if wk not in seen_weeks:
                if len(seen_weeks) < 4:
                    expected_keep.add(age)
                seen_weeks.append(wk)
        self.assertEqual(
            cands, {str(dumps[a]) for a in range(40) if a not in expected_keep}
        )
        for a in expected_keep:
            self.assertEqual(items[str(dumps[a])].verdict, Verdict.KEEP, a)

    # K3
    def test_k3_unverified_group_yields_no_candidates(self) -> None:
        bad = CORRUPT_DB_BYTES
        paths = []
        for n, age in enumerate((0, 1, 20, 30)):
            paths.append(self._file(f"app-2026010{n + 1}.db", age, data=bad))
        items, _ = self._scan()
        self.assertEqual(self._candidates(items), set())
        for p in paths:
            self.assertEqual(items[str(p)].verdict, Verdict.KEEP)
            self.assertIn("no verified copy", items[str(p)].reason)

    def test_verified_older_copy_does_not_rescue_unverified_kept_copy(self) -> None:
        bad = CORRUPT_DB_BYTES
        self._file("app-20260101.db", 0, data=bad)  # newest, corrupt
        old_good = self._sqlite("app-20250101.db", 90)
        items, _ = self._scan()
        # only kept copies are verified: the kept newest copy is corrupt
        self.assertEqual(self._candidates(items), set())
        self.assertEqual(items[str(old_good)].verdict, Verdict.KEEP)

    def test_gzip_verification(self) -> None:
        import gzip

        good = self.root / "d-20260101.sql.gz"
        with gzip.open(good, "wb") as fh:
            fh.write(b"select 1;")
        self.set_mtime_age(good, 0)
        old = self._file("d-20250101.sql.gz", 200, data=b"x")
        rules = (
            '[[rule]]\nid="g"\nprovider="fs"\nfind={name="*.sql.gz",type="file"}\n'
            'roots_from="backup_roots"\nclass="authored"\n'
            'keep={newest=1,verify="gzip"}\naction="report"\n'
        )
        items, _ = self._scan(rules_text=rules)
        self.assertEqual(self._candidates(items), {str(old)}, items[str(old)].reason)

        good.write_bytes(good.read_bytes()[:-6])  # truncate: no longer valid
        self.set_mtime_age(good, 0)
        items, _ = self._scan(rules_text=rules)
        self.assertEqual(self._candidates(items), set())

    # K4
    def test_k4_without_backup_roots_no_candidates_and_reason_shown(self) -> None:
        self._file("a.bak", 20)
        self._file("a.bak.1", 30)
        items, warnings = self._scan(machine=MachineConfig())
        self.assertEqual(self._candidates(items), set())
        self.assertNotIn(str(self.root / "a.bak.1"), items)
        self.assertIn("backup_roots", " ".join(warnings))

    def test_backup_exclude_and_roots_scope(self) -> None:
        self._file("keepdir/a.bak", 20)
        stale = self._file("keepdir/a.bak.1", 30)
        skipped = self._file("skip/b.bak", 20)
        skipped_old = self._file("skip/b.bak.1", 30)
        outside = self.work_dir / "elsewhere"
        outside.mkdir()
        elsewhere = outside / "c.bak"
        elsewhere.write_bytes(b"x")
        self.set_mtime_age(elsewhere, 50)
        machine = MachineConfig(
            backup_roots=(self.root,), backup_exclude=(self.root / "skip",)
        )
        items, _ = self._scan(machine=machine)
        self.assertEqual(self._candidates(items), {str(stale)})
        self.assertNotIn(str(skipped_old), items)
        self.assertNotIn(str(skipped), items)

    def test_git_tracked_or_unignored_never_candidate_ignored_is(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git not available")
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, env=self.env)
        (self.root / ".gitignore").write_text("ignored/\n", encoding="utf-8")
        tracked_new = self._file("t.bak", 20)
        tracked_old = self._file("t.bak.1", 30)
        ig_new = self._file("ignored/i.bak", 20)
        ig_old = self._file("ignored/i.bak.1", 30)
        items, _ = self._scan()
        self.assertEqual(self._candidates(items), {str(ig_old)})
        self.assertIn(str(tracked_new), items)
        # Retention runs before git_ignored in evaluate_fs_candidate, so the newest copy is kept by retention.
        self.assertEqual(items[str(tracked_new)].verdict, Verdict.KEEP)
        self.assertIn("kept by retention (newest)", items[str(tracked_new)].reason)
        self.assertEqual(items[str(tracked_old)].verdict, Verdict.KEEP)
        self.assertIn("git-ignored", items[str(tracked_old)].reason)
        self.assertIn(str(ig_new), items)
        self.assertEqual(items[str(ig_new)].verdict, Verdict.KEEP)
        self.assertIn("kept by retention (newest)", items[str(ig_new)].reason)

    def test_default_rules_unchanged_and_keep_validation(self) -> None:
        res = resolve_rules("backup-retention")
        self.assertEqual({r.id for r in res.rules}, {"bak-files", "db-dumps"})
        for rule in res.rules:
            self.assertEqual(str(rule.action.kind), "report")
            self.assertEqual(rule.roots_from, "backup_roots")
        from sweepsmith.rules import load_default_rules

        self.assertTrue(all(r.keep is None for r in load_default_rules().rules))
        base = (
            '[[rule]]\nid="x"\nprovider="fs"\nfind={name="*.bak",type="file"}\n'
            'class="authored"\n'
        )
        for extra in (
            'action="delete"\nkeep={newest=1}\n',
            'action="report"\nkeep={newest=0}\n',
            'action="report"\nkeep={verify="zip"}\n',
            'action="report"\nkeep={bogus=1}\n',
        ):
            self.assertTrue(load_rules_text(base + extra).errors, extra)
        self.assertEqual(load_rules_text(base + 'action="report"\nkeep={newest=2}\n').errors, ())

    # K5
    def test_k5_plan_is_read_only_and_pack_has_no_user_paths(self) -> None:
        self._file("a.bak", 20)
        self._file("a.bak.1", 30)
        machine = self.config_dir / "machine.toml"
        machine.write_text(f'backup_roots = ["{self.root}"]\n', encoding="utf-8")
        before = helpers.snapshot_tree(self.root)
        for cmd in ("plan", "scan"):
            out, err = io.StringIO(), io.StringIO()
            with (
                mock.patch.dict(os.environ, dict(self.env), clear=True),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
            ):
                rc = cli_main(
                    [cmd, "--root", str(self.root), "--machine", str(machine),
                     "--rules", "backup-retention", "--json"]
                )
            self.assertEqual(rc, 0, err.getvalue())
            json.loads(out.getvalue())
        self.assertEqual(helpers.snapshot_tree(self.root), before)
        self.assertNotIn("/Users/", PACK.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
