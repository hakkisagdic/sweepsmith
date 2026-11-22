"""Tests for ecosystem detection, marker matching, and symlink escape checks."""

import unittest
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.detect import (
    detect_ecosystems,
    find_present_markers,
    is_symlink_escaping,
)


class TestDetect(helpers.SandboxTestCase):
    def test_detect_ecosystems_across_stacks(self) -> None:
        proj = self.work_dir / "poly"
        proj.mkdir()
        (proj / "package.json").write_text("{}", encoding="utf-8")
        (proj / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
        (proj / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")

        ecosystems = detect_ecosystems(proj)
        self.assertEqual(ecosystems, ("node", "python", "rust"))

    def test_detect_ecosystems_empty_dir(self) -> None:
        empty = self.work_dir / "empty"
        empty.mkdir()
        self.assertEqual(detect_ecosystems(empty), ())

    def test_find_present_markers_ignores_broken_or_external_symlinks(self) -> None:
        proj = self.work_dir / "node-app"
        proj.mkdir()
        pkg = proj / "package.json"
        pkg.write_text("{}", encoding="utf-8")

        outside = self.tmp / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        (proj / "symlink.json").symlink_to(outside)

        found = find_present_markers(proj, ("package.json", "symlink.json"))
        self.assertEqual(found, (pkg,))

    def test_find_present_markers_matches_glob_patterns(self) -> None:
        proj = self.work_dir / "dotnet-proj"
        proj.mkdir()
        csproj = proj / "App.csproj"
        csproj.write_text("<Project />", encoding="utf-8")
        (proj / "README.md").write_text("# app", encoding="utf-8")
        sub = proj / "sub"
        sub.mkdir()
        (sub / "Nested.csproj").write_text("<Project />", encoding="utf-8")
        outside = self.tmp / "outside.csproj"
        outside.write_text("<Project />", encoding="utf-8")
        (proj / "Link.csproj").symlink_to(outside)

        patterns = ("*.csproj", "*.fsproj", "*.vbproj")
        self.assertEqual(find_present_markers(proj, patterns), (csproj,))

        fsproj = proj / "Lib.fsproj"
        fsproj.write_text("<Project />", encoding="utf-8")
        vbproj = proj / "Mod.vbproj"
        vbproj.write_text("<Project />", encoding="utf-8")
        self.assertEqual(
            find_present_markers(proj, patterns),
            (csproj, fsproj, vbproj),
        )

    def test_find_present_markers_glob_no_match_returns_empty(self) -> None:
        proj = self.work_dir / "no-dotnet"
        proj.mkdir()
        (proj / "README.md").write_text("# readme", encoding="utf-8")
        (proj / "package.json").write_text("{}", encoding="utf-8")
        (proj / "tool.sh").write_text("#!/bin/sh\n", encoding="utf-8")

        self.assertEqual(
            find_present_markers(proj, ("*.csproj", "*.fsproj", "*.vbproj")),
            (),
        )

    def test_is_symlink_escaping_detects_relative_and_absolute_escapes(self) -> None:
        root = self.work_dir / "scan-root"
        sub = root / "app" / "sub"
        sub.mkdir(parents=True)
        outside = self.tmp / "outside-dir"
        outside.mkdir()
        inside_target = root / "app" / "real"
        inside_target.mkdir()

        rel_escape = sub / "rel_escape"
        rel_escape.symlink_to(Path("../../..") / "outside-dir")
        abs_escape = sub / "abs_escape"
        abs_escape.symlink_to(outside)
        broken_escape = sub / "broken_escape"
        broken_escape.symlink_to(self.tmp / "does-not-exist")
        internal_link = sub / "internal"
        internal_link.symlink_to(Path("..") / "real")

        roots = (root,)
        self.assertTrue(is_symlink_escaping(rel_escape, roots))
        self.assertTrue(is_symlink_escaping(abs_escape, roots))
        self.assertTrue(is_symlink_escaping(broken_escape, roots))
        self.assertFalse(is_symlink_escaping(internal_link, roots))
        self.assertFalse(is_symlink_escaping(inside_target, roots))


if __name__ == "__main__":
    unittest.main()
