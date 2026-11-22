"""Tests for TOML rule parsing/validation and machine/repo configuration."""

import unittest
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.config import (
    load_machine_config,
    load_repo_config,
    matches_repo_glob,
)
from sweepsmith.model import ActionKind, ActionSpec, Cls, Item, Verdict
from sweepsmith.rules import load_default_rules, load_rules_text


class TestRules(helpers.SandboxTestCase):
    def test_default_rules_load_cleanly_and_cover_ecosystems(self) -> None:
        res = load_default_rules()
        self.assertEqual(res.errors, (), f"unexpected errors: {res.errors}")
        by_id = {r.id: r for r in res.rules}
        expected_ids = {
            "node-deps",
            "python-venv",
            "python-pycache",
            "rust-target",
            "gradle-cache",
            "project-build-dist",
            "xcode-derived-data",
            "uv-cache",
            "pnpm-store",
            "npm-cache",
            "pip-cache",
            "homebrew-cache",
            "hf-cache",
            "claude-worktrees",
            "agent-scratchpad",
            "log-dirs",
            "log-files",
            "pytest-cache",
            "mypy-cache",
            "ruff-cache",
            "next-build",
            "turbo-cache",
            "terraform-providers",
            "dotnet-bin-obj",
        }
        self.assertEqual(len(res.rules), 24)
        self.assertEqual(set(by_id.keys()), expected_ids)
        self.assertNotIn("dotnet-vs-cache", by_id)

        expected_regenerable_pack = {
            "pytest-cache": (
                (".pytest_cache",),
                ("pyproject.toml", "setup.py", "setup.cfg", "pytest.ini"),
                "pytest",
                "cache",
            ),
            "mypy-cache": (
                (".mypy_cache",),
                ("pyproject.toml", "mypy.ini"),
                "mypy",
                "cache",
            ),
            "ruff-cache": (
                (".ruff_cache",),
                ("pyproject.toml", "ruff.toml"),
                "ruff check",
                "cache",
            ),
            "next-build": (
                (".next",),
                ("package.json",),
                "npm run build",
                "build-other-config",
            ),
            "turbo-cache": (
                (".turbo",),
                ("package.json", "turbo.json"),
                "turbo run build",
                "cache",
            ),
            "terraform-providers": (
                (".terraform",),
                ("main.tf",),
                "terraform init",
                "deps-build",
            ),
        }
        expected_proofs = (
            "not_open",
            "not_symlink",
            "inside_root",
            "marker_present",
            "git_ignored",
        )
        for rule_id, (names, beside, rebuild, expected_tier) in expected_regenerable_pack.items():
            rule = by_id[rule_id]
            self.assertEqual(rule.provider, "fs")
            self.assertEqual(rule.cls, Cls.REGENERABLE)
            self.assertEqual(rule.tier, expected_tier)
            self.assertEqual(rule.prove, expected_proofs)
            self.assertEqual(rule.min_age_days, 7)
            self.assertEqual(rule.action.kind, ActionKind.RMTREE)
            self.assertEqual(rule.find.entry_type, "dir")
            self.assertEqual(rule.find.names, names)
            self.assertEqual(rule.find.beside, beside)
            self.assertEqual(rule.rebuild, rebuild)

        expected_tiers = {
            "python-pycache": "cache",
            "pytest-cache": "cache",
            "mypy-cache": "cache",
            "ruff-cache": "cache",
            "turbo-cache": "cache",
            "gradle-cache": "cache",
            "project-build-dist": "build-other-config",
            "rust-target": "build-other-config",
            "next-build": "build-other-config",
            "dotnet-bin-obj": "build-other-config",
            "node-deps": "deps-build",
            "python-venv": "deps-build",
            "terraform-providers": "deps-build",
        }
        for rule in res.rules:
            if rule.id in expected_tiers:
                self.assertEqual(rule.tier, expected_tiers[rule.id], rule.id)
                self.assertIn("git_ignored", rule.prove, rule.id)
            else:
                self.assertIsNone(rule.tier, rule.id)
                self.assertNotIn("git_ignored", rule.prove, rule.id)

        node = by_id["node-deps"]
        self.assertEqual(node.provider, "fs")
        self.assertEqual(node.cls, Cls.REGENERABLE)
        self.assertEqual(node.tier, "deps-build")
        self.assertEqual(node.min_age_days, 7)
        self.assertEqual(node.min_size_mb, 50)
        self.assertEqual(node.action.kind, ActionKind.RMTREE)
        self.assertEqual(node.find.beside, ("package.json",))
        self.assertEqual(node.rebuild, "npm ci")

        uv = by_id["uv-cache"]
        self.assertEqual(uv.action.kind, ActionKind.COMMAND)
        self.assertEqual(uv.action.argv, ("uv", "cache", "prune"))

        dotnet = by_id["dotnet-bin-obj"]
        self.assertEqual(dotnet.provider, "fs")
        self.assertEqual(dotnet.find.names, ("bin", "obj"))
        self.assertEqual(dotnet.find.entry_type, "dir")
        self.assertEqual(dotnet.find.beside, ("*.csproj", "*.fsproj", "*.vbproj"))
        self.assertEqual(dotnet.find.kind, "build")
        self.assertEqual(dotnet.cls, Cls.REGENERABLE)
        self.assertEqual(dotnet.tier, "build-other-config")
        self.assertEqual(dotnet.prove, expected_proofs)
        self.assertEqual(dotnet.min_age_days, 7)
        self.assertEqual(dotnet.min_size_mb, 0)
        self.assertEqual(dotnet.action.kind, ActionKind.RMTREE)
        self.assertEqual(dotnet.rebuild, "dotnet build")

    def test_beside_glob_marker_loads_and_invalid_separator_rejected(self) -> None:
        valid_toml = """
[[rule]]
id = "dotnet-glob"
provider = "fs"
find = { name = ["bin", "obj"], type = "dir", beside = ["*.csproj", "*.fsproj", "*.vbproj"], kind = "build" }
class = "regenerable"
prove = ["not_open", "not_symlink", "inside_root", "marker_present"]
min_age_days = 7
min_size_mb = 0
action = "delete"
rebuild = "dotnet build"
"""
        ok_res = load_rules_text(valid_toml)
        self.assertEqual(ok_res.errors, ())
        self.assertEqual(len(ok_res.rules), 1)
        self.assertEqual(
            ok_res.rules[0].find.beside, ("*.csproj", "*.fsproj", "*.vbproj")
        )

        invalid_toml = """
[[rule]]
id = "bad-glob"
provider = "fs"
find = { name = "bin", type = "dir", beside = ["a/*.csproj"] }
class = "regenerable"
action = "delete"
"""
        bad_res = load_rules_text(invalid_toml)
        self.assertEqual(bad_res.rules, ())
        self.assertEqual(len(bad_res.errors), 1)
        self.assertIn("find.beside marker 'a/*.csproj' is invalid", bad_res.errors[0])

    def test_valid_rule_with_all_fields(self) -> None:
        toml_text = """
[[rule]]
id = "custom-deps"
provider = "fs"
find = { name = "vendor", type = "dir", beside = ["go.mod"], kind = "deps" }
class = "regenerable"
prove = ["not_open", "not_symlink", "inside_root", "marker_present"]
min_age_days = 14
min_size_mb = 25.5
action = "delete"
rebuild = "go mod vendor"
"""
        res = load_rules_text(toml_text)
        self.assertEqual(res.errors, ())
        self.assertEqual(len(res.rules), 1)
        r = res.rules[0]
        self.assertEqual(r.id, "custom-deps")
        self.assertEqual(r.find.names, ("vendor",))
        self.assertEqual(r.find.beside, ("go.mod",))
        self.assertEqual(r.find.kind, "deps")
        self.assertEqual(r.min_age_days, 14.0)
        self.assertEqual(r.min_size_mb, 25.5)
        self.assertEqual(r.action.kind, ActionKind.RMTREE)

    def test_unknown_field_rejects_rule_only(self) -> None:
        toml_text = """
[[rule]]
id = "bad-extra"
provider = "fs"
find = { name = "node_modules" }
class = "regenerable"
action = "delete"
mystery = true

[[rule]]
id = "good-one"
provider = "fs"
find = { name = "__pycache__" }
class = "regenerable"
action = "delete"
"""
        res = load_rules_text(toml_text)
        self.assertEqual(len(res.rules), 1)
        self.assertEqual(res.rules[0].id, "good-one")
        self.assertEqual(len(res.errors), 1)
        self.assertIn("bad-extra", res.errors[0])
        self.assertIn("mystery", res.errors[0])

    def test_unknown_find_field_rejects_rule(self) -> None:
        toml_text = """
[[rule]]
id = "bad-find"
provider = "fs"
find = { name = "dist", bogus = "x" }
class = "regenerable"
action = "delete"
"""
        res = load_rules_text(toml_text)
        self.assertEqual(res.rules, ())
        self.assertEqual(len(res.errors), 1)
        self.assertIn("bogus", res.errors[0])

    def test_wrong_types_and_bool_rejected(self) -> None:
        cases = [
            ("bool-age", 'min_age_days = true\nmin_size_mb = 1\naction = "delete"'),
            ("bool-size", 'min_age_days = 1\nmin_size_mb = false\naction = "delete"'),
            ("neg-age", 'min_age_days = -1\naction = "delete"'),
            ("bad-cls", 'class = "bogus"\naction = "delete"'),
            ("bad-provider", 'provider = "cloud"\naction = "delete"'),
            ("bad-prove", 'prove = ["always_ok"]\naction = "delete"'),
            ("bad-tier", 'tier = "fast"\naction = "delete"'),
            ("bool-tier", 'tier = true\naction = "delete"'),
            ("bad-action", 'action = "destroy"'),
            ("empty-cmd", 'action = []'),
        ]
        for rule_id, extra in cases:
            if "class =" not in extra:
                extra = 'class = "regenerable"\n' + extra
            if "provider =" not in extra:
                extra = 'provider = "fs"\n' + extra
            toml_text = f"""
[[rule]]
id = "{rule_id}"
find = {{ name = "cache" }}
{extra}
"""
            res = load_rules_text(toml_text)
            self.assertEqual(res.rules, (), f"expected rejection for {rule_id}")
            self.assertEqual(len(res.errors), 1, f"expected error message for {rule_id}")
            self.assertIn(rule_id, res.errors[0])

    def test_duplicate_rule_id_rejected(self) -> None:
        toml_text = """
[[rule]]
id = "dup"
provider = "fs"
find = { name = "a" }
class = "regenerable"
action = "delete"

[[rule]]
id = "dup"
provider = "fs"
find = { name = "b" }
class = "regenerable"
action = "delete"
"""
        res = load_rules_text(toml_text)
        self.assertEqual(len(res.rules), 1)
        self.assertEqual(len(res.errors), 1)
        self.assertIn("dup", res.errors[0])

    def test_rule_tier_and_git_ignored_proof_plus_item_fields(self) -> None:
        toml_text = """
[[rule]]
id = "r-cache"
provider = "fs"
find = { name = ".cache-x" }
class = "regenerable"
tier = "cache"
prove = ["not_open", "git_ignored"]
action = "delete"

[[rule]]
id = "r-build"
provider = "fs"
find = { name = "out" }
class = "regenerable"
tier = "build-other-config"
action = "delete"

[[rule]]
id = "r-deps"
provider = "fs"
find = { name = "vendor" }
class = "regenerable"
tier = "deps-build"
action = "delete"

[[rule]]
id = "r-untiered"
provider = "fs"
find = { name = "logs" }
class = "authored"
action = "report"
"""
        res = load_rules_text(toml_text)
        self.assertEqual(res.errors, ())
        by_id = {r.id: r for r in res.rules}
        self.assertEqual(by_id["r-cache"].tier, "cache")
        self.assertEqual(by_id["r-cache"].prove, ("not_open", "git_ignored"))
        self.assertEqual(by_id["r-build"].tier, "build-other-config")
        self.assertEqual(by_id["r-deps"].tier, "deps-build")
        self.assertIsNone(by_id["r-untiered"].tier)

        untiered_item = Item(
            id="id1",
            provider="fs",
            kind="caches",
            path="/tmp/uv",
            size_bytes=1024,
            age_days=10.0,
            owner=None,
            cls=Cls.REGENERABLE,
            verdict=Verdict.CANDIDATE,
            reason="stale and unused",
            action=ActionSpec(ActionKind.RMTREE),
            undo="uv cache prune",
        )
        untiered_dict = untiered_item.to_dict()
        self.assertIn("activity_days", untiered_dict)
        self.assertIn("tier", untiered_dict)
        self.assertIsNone(untiered_dict["activity_days"])
        self.assertIsNone(untiered_dict["tier"])

        tiered_item = Item(
            id="id2",
            provider="fs",
            kind="caches",
            path="/tmp/repo/.pytest_cache",
            size_bytes=2048,
            age_days=10.0,
            owner=None,
            cls=Cls.REGENERABLE,
            verdict=Verdict.CANDIDATE,
            reason="stale and unused",
            action=ActionSpec(ActionKind.RMTREE),
            undo="pytest",
            tier="cache",
            activity_days=1.23456,
        )
        tiered_dict = tiered_item.to_dict()
        self.assertEqual(tiered_dict["tier"], "cache")
        self.assertEqual(tiered_dict["activity_days"], 1.235)

        with self.assertRaises(ValueError):
            Item(
                id="id3",
                provider="fs",
                kind="caches",
                path="/tmp/bad",
                size_bytes=0,
                age_days=0.0,
                owner=None,
                cls=Cls.REGENERABLE,
                verdict=Verdict.KEEP,
                reason="bad",
                action=ActionSpec(ActionKind.REPORT),
                undo="",
                activity_days=-0.5,
            )


class TestConfig(helpers.SandboxTestCase):
    def test_machine_config_loads_and_expands_against_custom_home(self) -> None:
        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text(
            """
roots = ["~/work", "/tmp/scratch"]
protected = ["~/secrets"]
alarm_gb = 45
notify_cmd = ["echo", "alert"]
ledger_mirror = "~/actions.md"

[temp_prefixes]
"acme-*" = "worker-a"
"tmp-bot-" = "worker-b"
""",
            encoding="utf-8",
        )
        warnings: list[str] = []
        cfg = load_machine_config(machine_file, home=self.home, warnings=warnings)
        self.assertEqual(warnings, [])
        self.assertEqual(cfg.roots, (self.home / "work", Path("/tmp/scratch")))
        self.assertEqual(cfg.protected, (self.home / "secrets",))
        self.assertEqual(cfg.temp_prefixes, {"acme-*": "worker-a", "tmp-bot-": "worker-b"})
        self.assertEqual(cfg.alarm_gb, 45.0)
        self.assertEqual(cfg.notify_cmd, ("echo", "alert"))
        self.assertEqual(cfg.ledger_mirror, self.home / "actions.md")

    def test_repo_config_rejects_outside_paths_as_a_whole(self) -> None:
        repo = self.work_dir / "proj"
        repo.mkdir(parents=True)
        for bad_line in (
            'keep = ["data/**", "/etc/passwd"]',
            'keep = ["../sibling/**"]',
            'keep = ["~/home-data/**"]',
            'outputs = ["../../escape"]',
            'tmp_prefix = "../bad-"',
        ):
            cfg_path = repo / ".sweepsmith.toml"
            cfg_path.write_text(f'{bad_line}\nowner = "alice"\n', encoding="utf-8")
            warnings: list[str] = []
            cfg = load_repo_config(cfg_path, repo_root=repo, warnings=warnings)
            self.assertIsNone(cfg, f"expected whole file ignored for {bad_line}")
            self.assertEqual(len(warnings), 1)

    def test_repo_config_glob_matching(self) -> None:
        self.assertTrue(matches_repo_glob("data/models/weights.bin", "data/models/**"))
        self.assertTrue(matches_repo_glob("data/models", "data/models/**"))
        self.assertFalse(matches_repo_glob("data/models_other/x", "data/models/**"))
        self.assertTrue(matches_repo_glob("node_modules", "node_modules"))
        self.assertTrue(matches_repo_glob("packages/a/node_modules", "**/node_modules"))
        self.assertTrue(matches_repo_glob(".cache/model.bin", ".cache/**"))
        self.assertFalse(matches_repo_glob("cache/model.bin", ".cache/**"))

    def test_repo_config_preserves_leading_dot_in_keep_globs(self) -> None:
        repo = self.work_dir / "dotrepo"
        repo.mkdir(parents=True)
        cfg_path = repo / ".sweepsmith.toml"
        cfg_path.write_text('keep = ["./.hidden/**", ".venv"]\n', encoding="utf-8")
        warnings: list[str] = []
        cfg = load_repo_config(cfg_path, repo_root=repo, warnings=warnings)
        self.assertIsNotNone(cfg)
        assert cfg is not None
        self.assertEqual(cfg.keep, (".hidden/**", ".venv"))
        self.assertEqual(warnings, [])


if __name__ == "__main__":
    unittest.main()
