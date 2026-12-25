"""Tests for the filesystem provider, .sweepsmith.toml rules, unsure handling, and reports."""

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
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ActionKind, ActionSpec, Cls, ScanContext, Verdict
from sweepsmith.providers.fs import FsProvider
from sweepsmith.report import build_report, format_json, format_text
from sweepsmith.rules import load_default_rules, load_rules_text
from sweepsmith.run import Runner

MiB = 1024 * 1024


class TestFsProviderAndReport(helpers.SandboxTestCase):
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

    def test_k2_fixture_tree_classification(self) -> None:
        scan_root = self.work_dir / "scan-root"
        scan_root.mkdir()
        outside_dir = self.tmp / "outside-secret"
        outside_dir.mkdir()
        self.write_sized_file(outside_dir / "keep-me.txt", 1024, age_days=30)

        # 1. Node project: old (20d) & large (51 MiB) -> candidate, regenerable
        node_old_large = scan_root / "node-old-large"
        self.write_sized_file(node_old_large / "package.json", 32, age_days=20)
        self.write_sized_file(
            node_old_large / "node_modules" / "pkg" / "bundle.bin",
            51 * MiB,
            age_days=20,
        )
        self.set_tree_age(node_old_large, 20)

        # 2. Node project: recent (2d) & large -> keep
        node_recent = scan_root / "node-recent"
        self.write_sized_file(node_recent / "package.json", 32, age_days=2)
        self.write_sized_file(
            node_recent / "node_modules" / "pkg" / "bundle.bin",
            51 * MiB,
            age_days=2,
        )
        self.set_tree_age(node_recent, 2)

        # 3. Node project: old (20d) & small (1 MiB) -> keep
        node_small = scan_root / "node-small"
        self.write_sized_file(node_small / "package.json", 32, age_days=20)
        self.write_sized_file(
            node_small / "node_modules" / "pkg" / "small.bin",
            1 * MiB,
            age_days=20,
        )
        self.set_tree_age(node_small, 20)

        # 4. Rust project: old target/ beside Cargo.toml -> candidate
        rust_proj = scan_root / "rust-proj"
        self.write_sized_file(rust_proj / "Cargo.toml", 40, age_days=10)
        self.write_sized_file(
            rust_proj / "target" / "debug" / "app.rlib", 4096, age_days=10
        )
        self.set_tree_age(rust_proj, 10)

        # 5. Python project: old .venv beside pyproject.toml -> candidate
        py_proj = scan_root / "py-proj"
        self.write_sized_file(py_proj / "pyproject.toml", 40, age_days=20)
        self.write_sized_file(
            py_proj / ".venv" / "lib" / "mod.py", 2048, age_days=20
        )
        self.set_tree_age(py_proj, 20)

        # 6. Orphan node_modules without package.json -> keep
        orphan = scan_root / "orphan-node"
        self.write_sized_file(
            orphan / "node_modules" / "pkg" / "bundle.bin", 51 * MiB, age_days=15
        )
        self.set_tree_age(orphan, 15)

        # 7. Stale temp folder with configured prefix & owner -> candidate, owner shown
        stale_tmp = scan_root / "acme-run-old"
        self.write_sized_file(stale_tmp / "out.txt", 4096, age_days=3)
        self.set_tree_age(stale_tmp, 3)

        # 8. Fresh temp folder with configured prefix -> keep
        fresh_tmp = scan_root / "acme-run-fresh"
        self.write_sized_file(fresh_tmp / "out.txt", 4096, age_days=0.1)
        self.set_tree_age(fresh_tmp, 0.1)

        # 9. Symlink pointing outside root -> never followed, keep
        outside_link = scan_root / "escape-link"
        outside_link.symlink_to(outside_dir)

        machine = MachineConfig(temp_prefixes={"acme-*": "worker-a"})
        items, report = self._scan_with_context(roots=(scan_root,), machine=machine)
        by_path = {it.path: it for it in items}

        it1 = by_path[str(node_old_large / "node_modules")]
        self.assertEqual(it1.verdict, Verdict.CANDIDATE)
        self.assertEqual(it1.cls, Cls.REGENERABLE)

        it2 = by_path[str(node_recent / "node_modules")]
        self.assertEqual(it2.verdict, Verdict.KEEP)

        it3 = by_path[str(node_small / "node_modules")]
        self.assertEqual(it3.verdict, Verdict.KEEP)

        it4 = by_path[str(rust_proj / "target")]
        self.assertEqual(it4.verdict, Verdict.CANDIDATE)
        self.assertEqual(it4.cls, Cls.REGENERABLE)

        it5 = by_path[str(py_proj / ".venv")]
        self.assertEqual(it5.verdict, Verdict.CANDIDATE)
        self.assertEqual(it5.cls, Cls.REGENERABLE)

        it6 = by_path[str(orphan / "node_modules")]
        self.assertEqual(it6.verdict, Verdict.KEEP)

        it7 = by_path[str(stale_tmp)]
        self.assertEqual(it7.verdict, Verdict.CANDIDATE)
        self.assertEqual(it7.owner, "worker-a")

        it8 = by_path[str(fresh_tmp)]
        self.assertEqual(it8.verdict, Verdict.KEEP)
        self.assertEqual(it8.owner, "worker-a")

        it9 = by_path[str(outside_link)]
        self.assertEqual(it9.verdict, Verdict.KEEP)
        self.assertNotIn(str(outside_dir), by_path)
        self.assertNotIn(str(outside_dir / "keep-me.txt"), by_path)

        # Verify marker recency: old node_modules beside recent package.json stays keep
        recent_marker_proj = scan_root / "node-recent-marker"
        self.write_sized_file(
            recent_marker_proj / "node_modules" / "pkg" / "bundle.bin",
            51 * MiB,
            age_days=20,
        )
        self.set_tree_age(recent_marker_proj, 20)
        self.write_sized_file(recent_marker_proj / "package.json", 32, age_days=1)

        items_marker, _ = self._scan_with_context(
            roots=(recent_marker_proj,), machine=machine
        )
        self.assertEqual(len(items_marker), 1)
        self.assertEqual(items_marker[0].verdict, Verdict.KEEP)

        # K6: verify totals by category and class in both text and JSON
        text_out = format_text(report)
        self.assertIn("worker-a", text_out)
        self.assertIn("Totals by category", text_out)
        self.assertIn("Totals by class", text_out)
        self.assertIn("deps/build", text_out)
        self.assertIn("regenerable", text_out)

        payload = json.loads(format_json(report))
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(
            payload["totals_by_category"]["deps/build"]["candidate_count"], 3
        )
        self.assertEqual(payload["totals_by_category"]["temp"]["candidate_count"], 1)
        self.assertEqual(payload["totals_by_class"]["regenerable"]["candidate_count"], 4)

    def test_k4_sweepsmith_toml_keep_and_reject_outside_paths(self) -> None:
        root = self.work_dir / "repos"
        repo_valid = root / "valid-repo"
        self.write_sized_file(repo_valid / "package.json", 32, age_days=20)
        self.write_sized_file(
            repo_valid / "node_modules" / "pkg" / "big.bin", 51 * MiB, age_days=20
        )
        (repo_valid / ".sweepsmith.toml").write_text(
            'keep = ["node_modules"]\nowner = "team-x"\n',
            encoding="utf-8",
        )
        self.set_tree_age(repo_valid, 20)

        repo_bad_abs = root / "bad-abs-repo"
        self.write_sized_file(repo_bad_abs / "package.json", 32, age_days=20)
        self.write_sized_file(
            repo_bad_abs / "node_modules" / "pkg" / "big.bin", 51 * MiB, age_days=20
        )
        (repo_bad_abs / ".sweepsmith.toml").write_text(
            'keep = ["node_modules", "/etc/passwd"]\n',
            encoding="utf-8",
        )
        self.set_tree_age(repo_bad_abs, 20)

        repo_bad_dotdot = root / "bad-dotdot-repo"
        self.write_sized_file(repo_bad_dotdot / "package.json", 32, age_days=20)
        self.write_sized_file(
            repo_bad_dotdot / "node_modules" / "pkg" / "big.bin", 51 * MiB, age_days=20
        )
        (repo_bad_dotdot / ".sweepsmith.toml").write_text(
            'keep = ["node_modules", "../other/**"]\n',
            encoding="utf-8",
        )
        self.set_tree_age(repo_bad_dotdot, 20)

        items, report = self._scan_with_context(roots=(root,))
        by_path = {it.path: it for it in items}

        self.assertEqual(by_path[str(repo_valid / "node_modules")].verdict, Verdict.KEEP)
        self.assertIn(".sweepsmith.toml", by_path[str(repo_valid / "node_modules")].reason)

        # Invalid repo configs are ignored as a whole with warnings; scan continues
        self.assertEqual(
            by_path[str(repo_bad_abs / "node_modules")].verdict, Verdict.CANDIDATE
        )
        self.assertEqual(
            by_path[str(repo_bad_dotdot / "node_modules")].verdict, Verdict.CANDIDATE
        )
        self.assertGreaterEqual(len(report.warnings), 2)

    def test_k5_lsof_fail_du_timeout_and_protected_never_candidate(self) -> None:
        root = self.work_dir / "k5"
        proj = root / "app"
        self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(proj / "target" / "debug" / "bin", 4096, age_days=10)
        protected_dir = root / "protected-vault"
        self.write_sized_file(protected_dir / "target" / "keep.bin", 4096, age_days=10)
        self.write_sized_file(protected_dir / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(proj / ".git" / "target" / "obj", 4096, age_days=10)
        self.set_tree_age(root, 10)

        # Custom rule trying to match everything named "target" even in protected areas
        custom = load_rules_text(
            """
[[rule]]
id = "all-targets"
provider = "fs"
find = { name = "target", type = "dir", kind = "build" }
class = "regenerable"
prove = ["not_open", "not_symlink", "inside_root"]
min_age_days = 1
min_size_mb = 0
action = "delete"
rebuild = "cargo build"
"""
        ).rules

        machine = MachineConfig(protected=(protected_dir,))

        # 1. Protected path never appears as candidate
        items_ok, _ = self._scan_with_context(
            roots=(root,), machine=machine, rules=custom
        )
        candidate_paths = {it.path for it in items_ok if it.verdict == Verdict.CANDIDATE}
        self.assertEqual(candidate_paths, {str(proj / "target")})
        self.assertNotIn(str(protected_dir / "target"), {it.path for it in items_ok})
        self.assertNotIn(str(proj / ".git" / "target"), {it.path for it in items_ok})

        # 2. Fake lsof fails -> affected item becomes keep (unsure: ...)
        items_lsof, _ = self._scan_with_context(
            roots=(root,),
            machine=machine,
            rules=custom,
            env={**self.env, "FAKE_LSOF_EXIT": "1"},
        )
        t_lsof = next(it for it in items_lsof if it.path == str(proj / "target"))
        self.assertEqual(t_lsof.verdict, Verdict.KEEP)
        self.assertTrue(t_lsof.verdict_label.startswith("keep (unsure: "))

        # 3. Fake du times out -> affected item becomes keep (unsure: ...)
        items_du, _ = self._scan_with_context(
            roots=(root,),
            machine=machine,
            rules=custom,
            env={**self.env, "FAKE_DU_SLEEP": "1.5"},
            timeout=0.1,
        )
        t_du = next(it for it in items_du if it.path == str(proj / "target"))
        self.assertEqual(t_du.verdict, Verdict.KEEP)
        self.assertTrue(t_du.verdict_label.startswith("keep (unsure: "))

    def test_links_outside_the_roots_are_one_text_line_per_root(self) -> None:
        outside = self.tmp / "outside-area"
        outside.mkdir()
        roots = (self.work_dir / "root-a", self.work_dir / "root-b")
        links = []
        for root, count in zip(roots, (5, 2), strict=True):
            (root / "sub").mkdir(parents=True)
            for idx in range(count):
                link = root / "sub" / f"away-{idx}"
                link.symlink_to(outside)
                links.append(link)

        _, report = self._scan_with_context(roots=roots)

        text = format_text(report)
        self.assertNotIn("away-", text)
        self.assertEqual(text.count("symlink outside root"), 2)
        for root, count in zip(roots, (5, 2), strict=True):
            self.assertIn(f"{count} symbolic link(s) under {root} ", text)

        # JSON still lists every link, always as keep, and nothing touches them.
        payload = json.loads(format_json(report))
        listed = {it["path"]: it for it in payload["items"]}
        self.assertEqual(sorted(listed), sorted(str(link) for link in links))
        self.assertEqual({it["verdict"] for it in listed.values()}, {"keep"})
        self.assertTrue(all(link.is_symlink() for link in links))

    def test_k6_docs_report_documents_json_keys(self) -> None:
        doc_path = Path(__file__).resolve().parent.parent / "docs" / "REPORT.md"
        self.assertTrue(doc_path.exists(), "docs/REPORT.md is missing")
        doc_text = doc_path.read_text(encoding="utf-8")
        for key in (
            "schema_version",
            "generated_at",
            "roots",
            "warnings",
            "summary",
            "totals_by_category",
            "totals_by_class",
            "items",
            "activity_days",
            "tier",
            "verdict_label",
            "action",
            "undo",
        ):
            self.assertIn(key, doc_text)

    def test_home_subpath_caches_scanned_while_protected_home_dirs_skipped(self) -> None:
        uv_cache = self.home / ".cache" / "uv"
        self.write_sized_file(uv_cache / "archive.tar", 55 * MiB, age_days=14)
        self.set_tree_age(uv_cache, 14)

        ssh_dir = self.home / ".ssh"
        self.write_sized_file(ssh_dir / "id_test", 1024, age_days=30)
        self.set_tree_age(ssh_dir, 30)

        app_support = self.home / "Library" / "Application Support" / "SomeApp"
        self.write_sized_file(app_support / "state.db", 55 * MiB, age_days=30)
        self.set_tree_age(app_support, 30)

        items, _ = self._scan_with_context(roots=(self.home,))
        by_path = {it.path: it for it in items}
        self.assertIn(str(uv_cache), by_path)
        self.assertEqual(by_path[str(uv_cache)].verdict, Verdict.CANDIDATE)
        self.assertEqual(by_path[str(uv_cache)].action.argv, ("uv", "cache", "prune"))
        self.assertNotIn(str(ssh_dir), by_path)
        self.assertNotIn(str(app_support), by_path)

    def _run_scan_json_cli(self, scan_root: Path) -> dict:
        out = io.StringIO()
        err = io.StringIO()
        argv = [
            "scan",
            "--root",
            str(scan_root),
            "--home",
            str(self.home),
            "--state-dir",
            str(self.state_dir),
            "--json",
        ]
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.main(argv)
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(err.getvalue(), "")
        return json.loads(out.getvalue())

    def test_next_build_cli_scan_json_candidate_with_package_json(self) -> None:
        sb = self.work_dir / "next-app"
        self.write_sized_file(sb / "package.json", 64, age_days=10)
        self.write_sized_file(sb / ".next" / "server" / "pages.js", 4096, age_days=10)
        self.set_tree_age(sb, 10)

        payload = self._run_scan_json_cli(sb)
        for warning in payload["warnings"]:
            self.assertNotIn("default.toml", warning)
        by_path = {it["path"]: it for it in payload["items"]}
        self.assertIn(str(sb / ".next"), by_path)
        item = by_path[str(sb / ".next")]
        self.assertEqual(item["rule_id"], "next-build")
        self.assertEqual(item["verdict"], "candidate")
        self.assertEqual(item["action"], {"kind": "rmtree", "argv": []})
        self.assertEqual(item["undo"], "npm run build")

    def test_next_build_without_package_json_is_not_candidate(self) -> None:
        sb = self.work_dir / "stray-next"
        self.write_sized_file(sb / ".next" / "cache.bin", 4096, age_days=10)
        self.set_tree_age(sb, 10)

        payload = self._run_scan_json_cli(sb)
        candidates = [it for it in payload["items"] if it["verdict"] == "candidate"]
        self.assertEqual(candidates, [])
        for it in payload["items"]:
            if it["path"] == str(sb / ".next"):
                self.assertEqual(it["verdict"], "keep")
                self.assertIn("missing marker", it["reason"])

    def test_pytest_cache_open_file_kept_with_in_use_reason(self) -> None:
        proj = self.work_dir / "py-pytest"
        self.write_sized_file(proj / "pytest.ini", 32, age_days=10)
        open_target = self.write_sized_file(
            proj / ".pytest_cache" / "v" / "cache" / "nodeids", 2048, age_days=10
        )
        self.set_tree_age(proj, 10)

        items_idle, _ = self._scan_with_context(roots=(proj,))
        idle_item = next(
            it for it in items_idle if it.path == str(proj / ".pytest_cache")
        )
        self.assertEqual(idle_item.rule_id, "pytest-cache")
        self.assertEqual(idle_item.verdict, Verdict.CANDIDATE)
        self.assertEqual(idle_item.undo, "pytest")

        items_open, _ = self._scan_with_context(
            roots=(proj,),
            env={**self.env, "FAKE_LSOF_OPEN_PATHS": str(open_target)},
        )
        open_item = next(
            it for it in items_open if it.path == str(proj / ".pytest_cache")
        )
        self.assertEqual(open_item.rule_id, "pytest-cache")
        self.assertEqual(open_item.verdict, Verdict.KEEP)
        self.assertIn("in use", open_item.reason)

    def test_terraform_providers_candidate_and_tfstate_never_listed(self) -> None:
        tf_proj = self.work_dir / "infra"
        self.write_sized_file(tf_proj / "main.tf", 64, age_days=20)
        self.write_sized_file(tf_proj / "terraform.tfstate", 512, age_days=20)
        self.write_sized_file(tf_proj / "terraform.tfstate.backup", 512, age_days=20)
        self.write_sized_file(tf_proj / ".terraform.lock.hcl", 256, age_days=20)
        self.write_sized_file(
            tf_proj / ".terraform" / "providers" / "provider.bin", 8192, age_days=20
        )
        self.set_tree_age(tf_proj, 20)

        file_only = self.work_dir / "tf-file-only"
        self.write_sized_file(file_only / "main.tf", 64, age_days=20)
        self.write_sized_file(file_only / ".terraform", 128, age_days=20)
        self.set_tree_age(file_only, 20)

        items, _ = self._scan_with_context(roots=(tf_proj, file_only))
        by_path = {it.path: it for it in items}

        tf_item = by_path[str(tf_proj / ".terraform")]
        self.assertEqual(tf_item.rule_id, "terraform-providers")
        self.assertEqual(tf_item.verdict, Verdict.CANDIDATE)
        # Rule `action = "delete"` maps to ActionKind.RMTREE on candidate items.
        self.assertEqual(tf_item.action, ActionSpec(ActionKind.RMTREE))
        self.assertEqual(tf_item.undo, "terraform init")

        for item_path in by_path:
            self.assertFalse(
                item_path.endswith("terraform.tfstate"),
                f"terraform.tfstate must never be listed: {item_path}",
            )
            self.assertFalse(item_path.endswith("terraform.tfstate.backup"))
            self.assertFalse(item_path.endswith(".terraform.lock.hcl"))
        self.assertNotIn(str(file_only / ".terraform"), by_path)

    def test_nested_regenerable_caches_and_stray_markerless_dirs(self) -> None:
        mono = self.work_dir / "monorepo"

        web = mono / "apps" / "web"
        self.write_sized_file(web / "package.json", 64, age_days=20)
        self.write_sized_file(web / ".next" / "trace", 2048, age_days=20)
        self.write_sized_file(web / ".turbo" / "turbo-build.bin", 2048, age_days=20)

        turbo_only = mono / "packages" / "shared"
        self.write_sized_file(turbo_only / "turbo.json", 64, age_days=20)
        self.write_sized_file(turbo_only / ".turbo" / "cache.bin", 2048, age_days=20)

        py_svc = mono / "services" / "api"
        self.write_sized_file(py_svc / "mypy.ini", 32, age_days=20)
        self.write_sized_file(py_svc / "ruff.toml", 32, age_days=20)
        self.write_sized_file(py_svc / "setup.cfg", 32, age_days=20)
        self.write_sized_file(py_svc / ".mypy_cache" / "meta.json", 2048, age_days=20)
        self.write_sized_file(py_svc / ".ruff_cache" / "0.1.0" / "cache", 2048, age_days=20)
        self.write_sized_file(py_svc / ".pytest_cache" / "README.md", 512, age_days=20)

        tf_env = mono / "infra" / "staging"
        self.write_sized_file(tf_env / "main.tf", 64, age_days=20)
        self.write_sized_file(tf_env / ".terraform" / "modules" / "mod.json", 1024, age_days=20)

        stray = mono / "notes" / "unrelated"
        for dirname in (
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".next",
            ".turbo",
            ".terraform",
        ):
            self.write_sized_file(stray / dirname / "data.bin", 2048, age_days=20)

        self.set_tree_age(mono, 20)

        items, _ = self._scan_with_context(roots=(mono,))
        by_path = {it.path: it for it in items}

        expected_candidates = {
            str(web / ".next"): ("next-build", "npm run build"),
            str(web / ".turbo"): ("turbo-cache", "turbo run build"),
            str(turbo_only / ".turbo"): ("turbo-cache", "turbo run build"),
            str(py_svc / ".mypy_cache"): ("mypy-cache", "mypy"),
            str(py_svc / ".ruff_cache"): ("ruff-cache", "ruff check"),
            str(py_svc / ".pytest_cache"): ("pytest-cache", "pytest"),
            str(tf_env / ".terraform"): ("terraform-providers", "terraform init"),
        }
        for target_path, (expected_rule, expected_undo) in expected_candidates.items():
            self.assertIn(target_path, by_path)
            item = by_path[target_path]
            self.assertEqual(item.verdict, Verdict.CANDIDATE, target_path)
            self.assertEqual(item.rule_id, expected_rule)
            self.assertEqual(item.undo, expected_undo)
            self.assertEqual(item.action, ActionSpec(ActionKind.RMTREE))

        for dirname in (
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".next",
            ".turbo",
            ".terraform",
        ):
            stray_item = by_path[str(stray / dirname)]
            self.assertEqual(stray_item.verdict, Verdict.KEEP)
            self.assertIn("missing marker", stray_item.reason)

    def test_dotnet_bin_obj_cli_scan_json_candidates(self) -> None:
        sb = self.work_dir / "dotnet-sb"

        proj_a = sb / "proj-a"
        self.write_sized_file(proj_a / "App.csproj", 64, age_days=10)
        self.write_sized_file(proj_a / "bin" / "Debug" / "x.dll", 4096, age_days=10)
        self.write_sized_file(proj_a / "obj" / "Debug" / "x.o", 4096, age_days=10)
        self.write_sized_file(proj_a / ".vs" / "settings.json", 128, age_days=10)
        self.set_tree_age(proj_a, 10)

        proj_fs = sb / "proj-fs"
        self.write_sized_file(proj_fs / "Lib.fsproj", 64, age_days=10)
        self.write_sized_file(proj_fs / "bin" / "Release" / "lib.dll", 4096, age_days=10)
        self.set_tree_age(proj_fs, 10)

        proj_vb = sb / "proj-vb"
        self.write_sized_file(proj_vb / "Mod.vbproj", 64, age_days=10)
        self.write_sized_file(proj_vb / "obj" / "Debug" / "mod.o", 4096, age_days=10)
        self.set_tree_age(proj_vb, 10)

        proj_fresh = sb / "proj-fresh"
        self.write_sized_file(proj_fresh / "Fresh.csproj", 64, age_days=2)
        self.write_sized_file(proj_fresh / "bin" / "Debug" / "f.dll", 4096, age_days=2)
        self.set_tree_age(proj_fresh, 2)

        payload = self._run_scan_json_cli(sb)
        for warning in payload["warnings"]:
            self.assertNotIn("default.toml", warning)

        by_path = {it["path"]: it for it in payload["items"]}
        for target in (
            proj_a / "bin",
            proj_a / "obj",
            proj_fs / "bin",
            proj_vb / "obj",
        ):
            self.assertIn(str(target), by_path)
            item = by_path[str(target)]
            self.assertEqual(item["verdict"], "candidate")
            self.assertEqual(item["rule_id"], "dotnet-bin-obj")
            self.assertEqual(item["undo"], "dotnet build")
            self.assertEqual(item["action"], {"kind": "rmtree", "argv": []})

        self.assertIn(str(proj_fresh / "bin"), by_path)
        self.assertEqual(by_path[str(proj_fresh / "bin")]["verdict"], "keep")
        self.assertNotIn(str(proj_a / ".vs"), by_path)

    def test_dotnet_bin_without_project_file_is_not_candidate(self) -> None:
        """Non-.NET bin/ is not a delete candidate: appears as keep with reason 'missing marker'."""
        sb = self.work_dir / "non-dotnet-bin"

        proj_b = sb / "proj-b"
        self.write_sized_file(proj_b / "bin" / "tool.sh", 128, age_days=10)

        proj_node = sb / "proj-node"
        self.write_sized_file(proj_node / "package.json", 64, age_days=10)
        self.write_sized_file(proj_node / "bin" / "cli.js", 128, age_days=10)

        proj_py = sb / "proj-py"
        self.write_sized_file(proj_py / "pyproject.toml", 64, age_days=10)
        self.write_sized_file(proj_py / "bin" / "run.py", 128, age_days=10)

        self.set_tree_age(sb, 10)

        payload = self._run_scan_json_cli(sb)
        candidates = [it for it in payload["items"] if it["verdict"] == "candidate"]
        self.assertEqual(candidates, [])

        by_path = {it["path"]: it for it in payload["items"]}
        for target in (proj_b / "bin", proj_node / "bin", proj_py / "bin"):
            self.assertIn(str(target), by_path)
            item = by_path[str(target)]
            self.assertEqual(item["rule_id"], "dotnet-bin-obj")
            self.assertEqual(item["verdict"], "keep")
            self.assertIn("missing marker", item["reason"])
            self.assertEqual(item["action"], {"kind": "report", "argv": []})
            self.assertNotEqual(item["action"]["kind"], ActionKind.RMTREE)

    def test_dotnet_bin_open_file_kept_with_in_use_reason(self) -> None:
        proj_c = self.work_dir / "proj-c"
        self.write_sized_file(proj_c / "App.csproj", 64, age_days=10)
        open_dll = self.write_sized_file(
            proj_c / "bin" / "Debug" / "app.dll", 4096, age_days=10
        )
        self.write_sized_file(proj_c / "obj" / "Debug" / "app.o", 4096, age_days=10)
        self.set_tree_age(proj_c, 10)

        items_idle, _ = self._scan_with_context(roots=(proj_c,))
        idle_by_path = {it.path: it for it in items_idle}
        for target in (proj_c / "bin", proj_c / "obj"):
            item = idle_by_path[str(target)]
            self.assertEqual(item.verdict, Verdict.CANDIDATE)
            self.assertEqual(item.rule_id, "dotnet-bin-obj")
            self.assertEqual(item.undo, "dotnet build")

        items_open, _ = self._scan_with_context(
            roots=(proj_c,),
            env={**self.env, "FAKE_LSOF_OPEN_PATHS": str(open_dll)},
        )
        open_by_path = {it.path: it for it in items_open}
        open_bin = open_by_path[str(proj_c / "bin")]
        self.assertEqual(open_bin.rule_id, "dotnet-bin-obj")
        self.assertEqual(open_bin.verdict, Verdict.KEEP)
        self.assertIn("in use", open_bin.reason)

        idle_obj = open_by_path[str(proj_c / "obj")]
        self.assertEqual(idle_obj.verdict, Verdict.CANDIDATE)


if __name__ == "__main__":
    unittest.main()
