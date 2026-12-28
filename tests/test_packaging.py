"""Tests for packaging metadata, README commands and CI workflows."""

from __future__ import annotations

import argparse
import fnmatch
import re
import tomllib
import unittest
from pathlib import Path

import sweepsmith
from sweepsmith.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = REPO_ROOT / "pyproject.toml"
README = REPO_ROOT / "README.md"
CHANGELOG = REPO_ROOT / "CHANGELOG.md"
RULES_DIR = REPO_ROOT / "src" / "sweepsmith" / "rules"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"

README_COMMAND_RE = re.compile(r"(?<![\w/.-])sweepsmith\s+([a-z][a-z0-9-]*)")


class TestPackaging(unittest.TestCase):
    def test_changelog_names_the_package_version(self) -> None:
        changelog = CHANGELOG.read_text(encoding="utf-8")
        version_heading = re.compile(
            rf"^## {re.escape(sweepsmith.__version__)} - \d{{4}}-\d{{2}}-\d{{2}}$",
            re.MULTILINE,
        )
        self.assertRegex(changelog, version_heading)
        sections = re.split(r"^## ", changelog, flags=re.MULTILINE)
        self.assertGreaterEqual(len(sections), 3)
        self.assertTrue(sections[1].startswith("Unreleased"))
        self.assertEqual(
            sections[1][len("Unreleased") :].strip(),
            "",
            "the Unreleased section should start empty after a release",
        )
        self.assertTrue(sections[2].startswith(sweepsmith.__version__))

    def test_every_bundled_rule_file_is_package_data(self) -> None:
        config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
        self.assertIn("version", config["project"].get("dynamic", []))
        self.assertEqual(
            config["tool"]["setuptools"]["dynamic"]["version"],
            {"attr": "sweepsmith.__version__"},
        )
        patterns = config["tool"]["setuptools"]["package-data"]["sweepsmith"]
        rule_files = sorted(RULES_DIR.glob("*.toml"))
        self.assertTrue(rule_files)
        for rule_file in rule_files:
            relative = f"rules/{rule_file.name}"
            self.assertTrue(
                any(fnmatch.fnmatch(relative, pattern) for pattern in patterns),
                f"{relative} does not match package-data patterns {patterns}",
            )

    def test_readme_commands_are_real(self) -> None:
        readme = README.read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=src python3 -m sweepsmith", readme)
        parser = build_parser()
        subparsers = next(
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        )
        known = set(subparsers.choices)
        documented = set(README_COMMAND_RE.findall(readme))
        self.assertTrue(documented)
        self.assertEqual(
            sorted(documented - known),
            [],
            "README documents commands that build_parser() does not provide",
        )

    def test_release_workflow_runs_for_tags_only(self) -> None:
        workflow = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        header = workflow.split("jobs:", 1)[0]
        self.assertNotIn("pull_request", header)
        self.assertNotIn("workflow_dispatch", header)
        self.assertNotIn("branches:", header)
        self.assertRegex(
            header,
            r"on:\s*\n\s+push:\s*\n\s+tags:\s*\n\s+- [\"']v\*[\"']",
        )
        for reference in re.findall(r"uses:\s*([^\s#]+)", workflow):
            self.assertRegex(reference, r"@[0-9a-f]{40}$")
        self.assertIn("environment: pypi", workflow)
        self.assertIn("id-token: write", workflow)
        self.assertIn("pypa/gh-action-pypi-publish@", workflow)
        for rule_name in ("default.toml", "agent-factory.toml", "backup-retention.toml"):
            self.assertIn(rule_name, workflow)

    def test_test_workflow_covers_matrix_and_wheel_smoke(self) -> None:
        workflow = (WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
        for expected in (
            "branches:",
            "main",
            "pull_request:",
            "workflow_dispatch:",
            "contents: read",
            "ubuntu-latest",
            '"3.12"',
            '"3.14"',
            "macos-latest",
            '"3.13"',
            "python -m unittest discover -s tests -t .",
            "PYTHONPATH: src",
            "python -m build",
            "sweepsmith",
            "--version",
            "scan --root",
            "--json",
        ):
            self.assertIn(expected, workflow)
        for reference in re.findall(r"uses:\s*([^\s#]+)", workflow):
            self.assertRegex(reference, r"@[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
