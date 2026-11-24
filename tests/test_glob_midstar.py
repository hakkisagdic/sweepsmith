"""Tests for middle '**' glob matching in sweepsmith.config.matches_repo_glob."""

import unittest

from sweepsmith.config import matches_repo_glob


class TestGlobMidstar(unittest.TestCase):
    def test_single_middle_doublestar(self) -> None:
        self.assertTrue(matches_repo_glob("a/b", "a/**/b"))
        self.assertTrue(matches_repo_glob("a/x/b", "a/**/b"))
        self.assertTrue(matches_repo_glob("a/x/y/b", "a/**/b"))
        self.assertFalse(matches_repo_glob("ab", "a/**/b"))
        self.assertFalse(matches_repo_glob("ax/b", "a/**/b"))
        self.assertFalse(matches_repo_glob("a/xb", "a/**/b"))

    def test_multiple_middle_doublestar(self) -> None:
        self.assertTrue(matches_repo_glob("a/x/b/y/c", "a/**/b/**/c"))
        self.assertTrue(matches_repo_glob("a/b/c", "a/**/b/**/c"))
        self.assertTrue(matches_repo_glob("a/b/y/c", "a/**/b/**/c"))
        self.assertTrue(matches_repo_glob("a/x/b/c", "a/**/b/**/c"))
        self.assertFalse(matches_repo_glob("a/bc", "a/**/b/**/c"))
        self.assertFalse(matches_repo_glob("ab/c", "a/**/b/**/c"))
        self.assertFalse(matches_repo_glob("a/bx/c", "a/**/b/**/c"))

    def test_consecutive_middle_doublestar(self) -> None:
        self.assertTrue(matches_repo_glob("a/b", "a/**/**/b"))
        self.assertTrue(matches_repo_glob("a/x/y/b", "a/**/**/b"))
        self.assertFalse(matches_repo_glob("ab", "a/**/**/b"))

    def test_leading_trailing_bare_and_ancestor_rule(self) -> None:
        self.assertTrue(matches_repo_glob("node_modules", "**/node_modules"))
        self.assertTrue(matches_repo_glob("packages/a/node_modules", "**/node_modules"))
        self.assertFalse(matches_repo_glob("xnode_modules", "**/node_modules"))

        self.assertTrue(matches_repo_glob("data/models", "data/models/**"))
        self.assertTrue(matches_repo_glob("data/models/weights.bin", "data/models/**"))
        self.assertFalse(matches_repo_glob("data/models_other/x", "data/models/**"))

        self.assertTrue(matches_repo_glob("a/b/c", "**"))

        self.assertTrue(matches_repo_glob("a/b/file.txt", "a/**/b"))
        self.assertTrue(matches_repo_glob("a/x/y/b/nested/file.txt", "a/**/b"))
        self.assertFalse(matches_repo_glob("ax/b/file.txt", "a/**/b"))


if __name__ == "__main__":
    unittest.main()
