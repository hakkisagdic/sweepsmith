"""Tests for authored-item quarantine classification and safety thresholds."""

import unittest

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ActionKind, ActionSpec, Cls, ScanContext, Verdict
from sweepsmith.providers.fs import FsProvider
from sweepsmith.report import build_report
from sweepsmith.rules import load_default_rules
from sweepsmith.run import Runner

MiB = 1024 * 1024


class TestAuthoredQuarantine(helpers.SandboxTestCase):
    def _scan_with_context(
        self,
        *,
        roots,
        machine=None,
        rules=None,
        env=None,
        timeout=60.0,
    ):
        run_env = self.env if env is None else env
        runner = Runner(timeout=timeout, env=run_env)
        inuse = InUseChecker(runner)
        if rules is None:
            loaded = load_default_rules()
            self.assertEqual(loaded.errors, ())
            active_rules = loaded.rules
        else:
            active_rules = tuple(rules)
        warnings: list[str] = []
        ctx = ScanContext(
            roots=tuple(roots),
            rules=active_rules,
            machine=machine or MachineConfig(),
            runner=runner,
            inuse=inuse,
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=run_env,
            warnings=warnings,
        )
        items = scan_all(ctx, providers=[FsProvider()])
        report = build_report(items, roots=ctx.roots, warnings=ctx.warnings)
        return items, report

    def test_old_large_logs_dir_is_authored_quarantine_candidate(self) -> None:
        root = self.work_dir / "old-large-logs"
        proj = root / "proj"
        logs_dir = proj / "logs"
        self.write_sized_file(logs_dir / "app.txt", 11 * MiB, age_days=10)
        self.set_tree_age(root, 10)

        items, _ = self._scan_with_context(roots=(root,))
        by_path = {it.path: it for it in items}

        self.assertIn(str(logs_dir), by_path)
        item = by_path[str(logs_dir)]
        self.assertEqual(item.cls, Cls.AUTHORED)
        self.assertEqual(item.verdict, Verdict.CANDIDATE)
        self.assertEqual(item.action, ActionSpec(ActionKind.QUARANTINE))
        self.assertEqual(item.action.kind, ActionKind.QUARANTINE)
        self.assertEqual(item.rule_id, "log-dirs")

    def test_recent_large_logs_dir_kept_as_recent(self) -> None:
        root = self.work_dir / "recent-large-logs"
        proj = root / "proj"
        logs_dir = proj / "logs"
        self.write_sized_file(logs_dir / "app.txt", 11 * MiB, age_days=2)
        self.set_tree_age(root, 2)

        items, _ = self._scan_with_context(roots=(root,))
        by_path = {it.path: it for it in items}

        self.assertIn(str(logs_dir), by_path)
        item = by_path[str(logs_dir)]
        self.assertEqual(item.cls, Cls.AUTHORED)
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertEqual(item.rule_id, "log-dirs")
        self.assertTrue(item.reason.startswith("recent"), item.reason)

    def test_old_small_logs_dir_kept_below_size_threshold(self) -> None:
        root = self.work_dir / "old-small-logs"
        proj = root / "proj"
        logs_dir = proj / "logs"
        self.write_sized_file(logs_dir / "app.txt", 1 * MiB, age_days=10)
        self.set_tree_age(root, 10)

        items, _ = self._scan_with_context(roots=(root,))
        by_path = {it.path: it for it in items}

        self.assertIn(str(logs_dir), by_path)
        item = by_path[str(logs_dir)]
        self.assertEqual(item.cls, Cls.AUTHORED)
        self.assertEqual(item.verdict, Verdict.KEEP)
        self.assertEqual(item.rule_id, "log-dirs")
        self.assertTrue(item.reason.startswith("below size threshold"), item.reason)

    def test_authored_candidates_never_use_rmtree(self) -> None:
        root = self.work_dir / "authored-tree"
        scratch_dir = root / "scratchpad"
        logs_dir = root / "proj" / "logs"
        log_file = root / "x.log"

        self.write_sized_file(scratch_dir / "notes.txt", 1024, age_days=10)
        self.write_sized_file(logs_dir / "app.txt", 11 * MiB, age_days=10)
        self.write_sized_file(log_file, 11 * MiB, age_days=10)
        self.set_tree_age(root, 10)

        items, _ = self._scan_with_context(roots=(root,))
        authored_candidates = [
            it
            for it in items
            if it.cls == Cls.AUTHORED and it.verdict == Verdict.CANDIDATE
        ]
        self.assertGreaterEqual(len(authored_candidates), 1)
        by_path_rule = {it.path: it.rule_id for it in authored_candidates}
        self.assertEqual(by_path_rule.get(str(scratch_dir)), "agent-scratchpad")
        self.assertEqual(by_path_rule.get(str(logs_dir)), "log-dirs")
        self.assertEqual(by_path_rule.get(str(log_file)), "log-files")

        for item in authored_candidates:
            self.assertNotEqual(item.action.kind, ActionKind.RMTREE)
            self.assertEqual(item.action, ActionSpec(ActionKind.QUARANTINE))


if __name__ == "__main__":
    unittest.main()
