"""Pin the container rules of the filesystem provider.

A matched directory is one item and nothing inside it is reported separately;
``com.apple.*`` directories are never temp items; a symlinked repo config is ignored.
"""

import os
import unittest
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.config import MachineConfig, load_repo_config
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ScanContext
from sweepsmith.providers.fs import FsProvider
from sweepsmith.report import build_report
from sweepsmith.rules import load_default_rules
from sweepsmith.run import Runner

KiB = 1024


class TestFsContainers(helpers.SandboxTestCase):
    def _scan_with_context(self, *, roots, machine=None):
        runner = Runner(timeout=60.0, env=self.env)
        loaded = load_default_rules()
        self.assertEqual(loaded.errors, ())
        warnings: list[str] = []
        ctx = ScanContext(
            roots=tuple(roots),
            rules=loaded.rules,
            machine=machine or MachineConfig(),
            runner=runner,
            inuse=InUseChecker(runner),
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=self.env,
            warnings=warnings,
        )
        items = scan_all(ctx, providers=[FsProvider()])
        report = build_report(items, roots=ctx.roots, warnings=ctx.warnings)
        return items, report

    def test_no_descendant_items_under_matched_containers(self) -> None:
        # If the `continue` after a matched container item in providers/fs.py is
        # removed, the scan descends into the container and this test fails
        # (children are listed, or the totals grow beyond three items).
        root = self.work_dir / "scan-root"
        node = root / "node-app"
        rust = root / "rust-app"
        py = root / "py-app"
        files = (
            node / "package.json",
            node / "node_modules" / "pkg" / "a.bin",
            node / "node_modules" / "pkg" / "node_modules" / "b.bin",
            rust / "Cargo.toml",
            rust / "target" / "debug" / "x.rlib",
            py / "pyproject.toml",
            py / ".venv" / "lib" / "z.py",
        )
        for path in files:
            self.write_sized_file(path, 2 * KiB, age_days=10)
        for project in (node, rust, py):
            self.set_tree_age(project, 10)

        items, report = self._scan_with_context(roots=[root])

        containers = {
            str(node / "node_modules"),
            str(rust / "target"),
            str(py / ".venv"),
        }
        paths = [str(item.path) for item in items]
        self.assertEqual(set(paths), containers)
        self.assertEqual(len(paths), len(set(paths)))
        for path in paths:
            for container in containers:
                self.assertFalse(
                    path.startswith(container + os.sep),
                    f"{path} is listed under matched container {container}",
                )
        self.assertEqual(report.summary["total_items"], 3)

    def test_com_apple_dir_not_temp_item(self) -> None:
        root = self.work_dir / "scan-root"
        for name in ("com.apple.scratch", "tmp-run"):
            self.write_sized_file(root / name / "data.bin", KiB, age_days=3)
            self.set_tree_age(root / name, 3)
        machine = MachineConfig(temp_prefixes={"com.apple.": "x", "tmp-": "owner-a"})

        items, _report = self._scan_with_context(roots=[root], machine=machine)

        by_name = {Path(str(item.path)).name: item for item in items}
        self.assertIn("tmp-run", by_name)
        self.assertEqual(by_name["tmp-run"].kind, "temp")
        self.assertNotIn("com.apple.scratch", by_name)

    def test_symlinked_repo_config_ignored(self) -> None:
        external = self.work_dir / "external.toml"
        external.write_text('keep = ["x"]\n', encoding="utf-8")

        linked_repo = self.work_dir / "linked-repo"
        linked_repo.mkdir()
        linked = linked_repo / ".sweepsmith.toml"
        os.symlink(external, linked)
        warnings: list[str] = []
        self.assertIsNone(load_repo_config(linked, warnings=warnings))
        self.assertEqual(len(warnings), 1)
        self.assertIn("symlinked repo config", warnings[0])

        # Control: a regular copy of the same TOML loads.
        plain_repo = self.work_dir / "plain-repo"
        plain_repo.mkdir()
        plain = plain_repo / ".sweepsmith.toml"
        plain.write_text(external.read_text(encoding="utf-8"), encoding="utf-8")
        plain_warnings: list[str] = []
        loaded = load_repo_config(plain, warnings=plain_warnings)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.keep, ("x",))
        self.assertEqual(plain_warnings, [])


if __name__ == "__main__":
    unittest.main()
