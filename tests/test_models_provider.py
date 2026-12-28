"""Tests for the read-only Models provider (D7-D8)."""

import ast
import json
import os
import pwd
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.config import MachineConfig
from sweepsmith.engine import scan_all
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ActionKind, ActionSpec, Cls, ScanContext, Verdict
from sweepsmith.providers.models import ModelsProvider
from sweepsmith.report import build_report, format_text
from sweepsmith.run import DEFAULT_TIMEOUT_SECONDS, Runner, is_allowed_argv

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
FORBIDDEN_ARGV_WORDS = frozenset({"rm", "rmi", "prune", "delete", "kill", "stop"})

GiB = 1024 ** 3
MiB = 1024 ** 2


class TestModelsProvider(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.ollama_bin = self.bin_dir / "ollama"
        fixture_lines = (FIXTURES_DIR / "fake-ollama").read_text(encoding="utf-8").splitlines(keepends=True)
        fixture_lines[0] = f"#!{sys.executable}\n"
        self.ollama_bin.write_text("".join(fixture_lines), encoding="utf-8")
        self.ollama_bin.chmod(0o755)
        self.ollama_state_file = self.tmp / "ollama-state.json"
        self.ollama_log_file = self.tmp / "ollama-argv.log"

    def _write_sparse_file(self, path: Path, size_bytes: int, *, age_days: float = 10.0) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            fh.truncate(size_bytes)
        self.set_mtime_age(path, age_days)
        return path

    def _write_ollama_state(self, models: list[dict]) -> None:
        self.ollama_state_file.write_text(
            json.dumps({"models": models}), encoding="utf-8"
        )

    def _scan_models(
        self,
        *,
        roots=(),
        ollama_models: list[dict] | None = None,
        machine: MachineConfig | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        use_scan_all: bool = False,
    ):
        if ollama_models is not None:
            self._write_ollama_state(ollama_models)
        elif not self.ollama_state_file.exists():
            self._write_ollama_state([])

        env = dict(self.env)
        env["FAKE_OLLAMA_STATE"] = str(self.ollama_state_file)
        env["FAKE_OLLAMA_LOG"] = str(self.ollama_log_file)
        if extra_env:
            env.update(extra_env)

        runner = Runner(timeout=timeout, env=env)
        inuse = InUseChecker(runner)
        ctx = ScanContext(
            roots=tuple(roots),
            rules=(),
            machine=machine or MachineConfig(),
            runner=runner,
            inuse=inuse,
            now=self.now,
            home=self.home,
            state_dir=self.state_dir,
            env=env,
        )
        provider = ModelsProvider()
        if use_scan_all:
            items = scan_all(ctx, providers=[provider])
        else:
            items = list(provider.scan(ctx))
        report = build_report(items, roots=ctx.roots, warnings=ctx.warnings)
        return items, report, ctx

    def _read_ollama_argvs(self) -> list[list[str]]:
        if not self.ollama_log_file.exists():
            return []
        lines = [
            ln for ln in self.ollama_log_file.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        return [json.loads(ln) for ln in lines]

    def test_d7_loose_2gb_gguf_authored_with_owner_guess(self) -> None:
        scan_root = self.work_dir / "models-root"
        scan_root.mkdir()

        # 1. Loose 2 GiB .gguf inside a repo with .sweepsmith.toml owner
        repo_proj = scan_root / "bench-repo"
        repo_proj.mkdir()
        (repo_proj / ".sweepsmith.toml").write_text('owner = "eval-worker"\n', encoding="utf-8")
        gguf_repo = self._write_sparse_file(
            repo_proj / "weights" / "llama-2g.gguf", 2 * GiB, age_days=12
        )

        # 2. Loose >1 GB .safetensors under a machine temp_prefixes folder
        prefixed_dir = scan_root / "mtr-bench-7"
        st_file = self._write_sparse_file(
            prefixed_dir / "model.safetensors", 1_500_000_000, age_days=8
        )

        # 3. Loose >1 GB .bin with no repo/prefix config -> falls back to uid guess under generic dir
        unconfigured = self._write_sparse_file(
            scan_root / "checkpoints" / "shard.bin", 1_200_000_000, age_days=5
        )

        # 4. Loose >1 GB .gguf under a non-generic project directory -> guesses project folder
        project_gguf = self._write_sparse_file(
            scan_root / "project-alpha" / "weights" / "model.gguf", 1_100_000_000, age_days=7
        )

        # 5. Small <1 GB .bin and symlinked .gguf must be ignored
        self._write_sparse_file(scan_root / "small.bin", 200 * MiB, age_days=20)
        outside = self._write_sparse_file(self.tmp / "outside.gguf", 2 * GiB, age_days=20)
        (scan_root / "linked.gguf").symlink_to(outside)

        machine = MachineConfig(temp_prefixes={"mtr-*": "session-mtr"})
        before = helpers.snapshot_tree(scan_root)
        items, report, _ = self._scan_models(
            roots=(scan_root,), machine=machine, ollama_models=[]
        )
        after = helpers.snapshot_tree(scan_root)
        self.assertEqual(before, after)

        by_path = {it.path: it for it in items}
        self.assertIn(str(gguf_repo), by_path)
        self.assertIn(str(st_file), by_path)
        self.assertIn(str(unconfigured), by_path)
        self.assertIn(str(project_gguf), by_path)
        self.assertNotIn(str(scan_root / "small.bin"), by_path)
        self.assertNotIn(str(scan_root / "linked.gguf"), by_path)
        self.assertNotIn(str(outside), by_path)

        g_item = by_path[str(gguf_repo)]
        self.assertEqual(g_item.provider, "models")
        self.assertEqual(g_item.kind, "model")
        self.assertEqual(g_item.category, "models")
        self.assertEqual(g_item.cls, Cls.AUTHORED)
        self.assertEqual(g_item.verdict, Verdict.KEEP)
        self.assertEqual(g_item.action, ActionSpec(ActionKind.REPORT))
        self.assertEqual(g_item.size_bytes, 2 * GiB)
        self.assertEqual(g_item.owner, "eval-worker")

        s_item = by_path[str(st_file)]
        self.assertEqual(s_item.cls, Cls.AUTHORED)
        self.assertEqual(s_item.verdict, Verdict.KEEP)
        self.assertEqual(s_item.owner, "session-mtr")

        u_item = by_path[str(unconfigured)]
        self.assertEqual(u_item.cls, Cls.AUTHORED)
        self.assertEqual(u_item.verdict, Verdict.KEEP)
        expected_user = pwd.getpwuid(os.getuid()).pw_name
        self.assertTrue(bool(u_item.owner))
        self.assertEqual(u_item.owner, expected_user)

        p_item = by_path[str(project_gguf)]
        self.assertEqual(p_item.cls, Cls.AUTHORED)
        self.assertEqual(p_item.owner, "project-alpha")

        self.assertEqual(report.summary["candidate_items"], 0)
        self.assertIn("eval-worker", format_text(report))

    def test_d7_huggingface_hub_and_ollama_models_are_regenerable_report_only(self) -> None:
        # Hugging Face hub cache with blobs + symlinked snapshot + .locks
        hf_hub = self.home / ".cache" / "huggingface" / "hub"
        model_dir = hf_hub / "models--acme--tiny-llama"
        blob = model_dir / "blobs" / "deadbeef"
        self.write_sized_file(blob, 512 * 1024, age_days=14)
        snap_dir = model_dir / "snapshots" / "rev1"
        snap_dir.mkdir(parents=True)
        (snap_dir / "model.gguf").symlink_to(blob)
        self.write_sized_file(hf_hub / ".locks" / "lockfile", 64, age_days=14)
        self.set_tree_age(hf_hub, 14)

        ollama_models = [
            {
                "name": "llama3:8b",
                "id": "365c0bd3c000",
                "size": "4.7 GB",
                "modified": "3 weeks ago",
            },
            {
                "name": "qwen2.5:7b-q4",
                "id": "845dbda0ea48",
                "size": "4.4 GiB",
                "modified": "2 days ago",
            },
        ]

        items, report, _ = self._scan_models(
            roots=(self.home,),
            ollama_models=ollama_models,
            use_scan_all=True,
        )
        by_path = {it.path: it for it in items}

        # HF hub entry exists, is regenerable, report only, and has hf download undo hint
        self.assertIn(str(model_dir), by_path)
        hf_item = by_path[str(model_dir)]
        self.assertEqual(hf_item.provider, "models")
        self.assertEqual(hf_item.kind, "model")
        self.assertEqual(hf_item.category, "models")
        self.assertEqual(hf_item.cls, Cls.REGENERABLE)
        self.assertEqual(hf_item.verdict, Verdict.KEEP)
        self.assertEqual(hf_item.verdict_label, "keep (report only)")
        self.assertEqual(hf_item.action, ActionSpec(ActionKind.REPORT))
        self.assertEqual(hf_item.undo, "hf download acme/tiny-llama")
        self.assertGreaterEqual(hf_item.size_bytes, 512 * 1024)

        # .locks is not reported as a model
        self.assertNotIn(str(hf_hub / ".locks"), by_path)
        # Snapshot symlink inside HF cache is NOT double-reported as loose authored weight
        self.assertNotIn(str(snap_dir / "model.gguf"), by_path)

        # Ollama models are regenerable, report only
        ollama_item = by_path["//ollama/model/llama3:8b"]
        self.assertEqual(ollama_item.cls, Cls.REGENERABLE)
        self.assertEqual(ollama_item.verdict, Verdict.KEEP)
        self.assertEqual(ollama_item.verdict_label, "keep (report only)")
        self.assertEqual(ollama_item.action, ActionSpec(ActionKind.REPORT))
        self.assertEqual(ollama_item.undo, "ollama pull llama3:8b")
        self.assertEqual(ollama_item.size_bytes, 4_700_000_000)
        self.assertAlmostEqual(ollama_item.age_days, 21.0, places=1)

        qwen_item = by_path["//ollama/model/qwen2.5:7b-q4"]
        self.assertEqual(qwen_item.cls, Cls.REGENERABLE)
        self.assertEqual(qwen_item.size_bytes, int(4.4 * GiB))
        self.assertAlmostEqual(qwen_item.age_days, 2.0, places=1)
        self.assertEqual(report.summary["candidate_items"], 0)

    def _write_ollama_manifest(
        self, store: Path, rel: str, config: tuple[str, int], *layers: tuple[str, int]
    ) -> None:
        """Write one made-up manifest and its blobs; a blob is (hex digit, size)."""
        parts = []
        for digit, size in (config, *layers):
            digest = "sha256:" + digit * 64
            parts.append({"digest": digest, "size": size})
            self.write_sized_file(store / "blobs" / digest.replace(":", "-"), size)
        path = store / "manifests" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"schemaVersion": 2, "config": parts[0], "layers": parts[1:]}),
            encoding="utf-8",
        )

    def test_ollama_blobs_count_once_and_models_show_their_own_size(self) -> None:
        library = "registry.ollama.ai/library"
        base = ("a", 9000)
        rows = [
            {"name": name, "size": "9.5 KB", "modified": "2 days ago"}
            for name in ("demo:base", "demo:tuned", "team/solo:latest")
        ]
        default_store = self.home / ".ollama" / "models"
        env_store = self.tmp / "ollama-store"
        for store, extra_env in (
            (default_store, {}),
            (env_store, {"OLLAMA_MODELS": str(env_store)}),
        ):
            with self.subTest(store=store.name):
                self._write_ollama_manifest(store, f"{library}/demo/base", ("b", 10), base)
                self._write_ollama_manifest(
                    store, f"{library}/demo/tuned", ("c", 20), base, ("d", 400)
                )
                self._write_ollama_manifest(
                    store, "registry.ollama.ai/team/solo/latest", ("e", 30), ("f", 5000)
                )
                items, report, ctx = self._scan_models(ollama_models=rows, extra_env=extra_env)
                by_path = {it.path: it for it in items}

                self.assertEqual(by_path["//ollama/model/demo:base"].size_bytes, 10)
                self.assertEqual(by_path["//ollama/model/demo:tuned"].size_bytes, 420)
                self.assertEqual(by_path["//ollama/model/team_solo:latest"].size_bytes, 5030)
                self.assertIn("shared with other models", by_path["//ollama/model/demo:base"].reason)
                self.assertEqual(by_path["//ollama/model/team_solo:latest"].reason, "report only")

                shared = by_path["//ollama/shared-blobs"]
                self.assertEqual(shared.size_bytes, 9000)
                self.assertEqual(shared.verdict, Verdict.KEEP)
                self.assertEqual(shared.action, ActionSpec(ActionKind.REPORT))

                on_disk = sum(p.stat().st_size for p in (store / "blobs").iterdir())
                self.assertEqual(report.totals_by_category["models"].bytes, on_disk)
                self.assertFalse(any("shared blobs" in w for w in ctx.warnings))

    def test_ollama_without_readable_store_says_blobs_may_count_twice(self) -> None:
        rows = [
            {"name": "demo:base", "size": "4 GB", "modified": "2 days ago"},
            {"name": "demo:tuned", "size": "5 GB", "modified": "2 days ago"},
        ]
        store = self.home / ".ollama" / "models"
        self._write_ollama_manifest(
            store, "registry.ollama.ai/library/demo/base", ("b", 10), ("a", 9000)
        )
        broken = store / "manifests" / "registry.ollama.ai" / "library" / "demo" / "tuned"
        broken.write_text("{not json", encoding="utf-8")

        items, _, ctx = self._scan_models(ollama_models=rows)
        self.assertEqual(
            sorted(it.size_bytes for it in items), [4_000_000_000, 5_000_000_000]
        )
        self.assertTrue(
            any("may count shared blobs more than once" in w for w in ctx.warnings),
            ctx.warnings,
        )

    def test_huggingface_cache_outside_the_hub_folders_is_counted_once(self) -> None:
        scan_root = self.work_dir / "bench"
        repo = scan_root / "hf-store" / "hub" / "models--acme--tiny-llama"
        blob = self.write_sized_file(repo / "blobs" / ("ab" * 32), 512 * 1024, age_days=14)
        for revision in ("rev1", "rev2"):
            snapshot = repo / "snapshots" / revision
            snapshot.mkdir(parents=True)
            (snapshot / "model.safetensors").symlink_to(blob)

        # Overlapping roots see the same cache twice; it is still one item.
        items, _, _ = self._scan_models(roots=(scan_root, scan_root / "hf-store"))
        self.assertEqual([it.path for it in items], [str(repo)])
        self.assertGreaterEqual(items[0].size_bytes, 512 * 1024)
        self.assertLess(items[0].size_bytes, 2 * 512 * 1024)
        self.assertEqual(items[0].verdict, Verdict.KEEP)
        self.assertEqual(items[0].undo, "hf download acme/tiny-llama")

    def test_hub_folder_reached_through_a_linked_cache_folder_is_counted_once(self) -> None:
        scan_root = self.work_dir / "big-disk"
        repo = scan_root / "cache" / "huggingface" / "hub" / "models--acme--tiny-llama"
        self.write_sized_file(repo / "blobs" / ("cd" * 32), 512 * 1024, age_days=14)
        (self.home / ".cache").symlink_to(scan_root / "cache")

        items, _, _ = self._scan_models(roots=(scan_root,))
        self.assertEqual(len([it for it in items if it.path.endswith(repo.name)]), 1)

    def test_hub_folder_that_is_a_link_itself_is_reported_at_its_real_path(self) -> None:
        scan_root = self.work_dir / "big-disk"
        repo = scan_root / "hub" / "models--acme--tiny-llama"
        self.write_sized_file(repo / "blobs" / ("ef" * 32), 512 * 1024, age_days=14)
        standard = self.home / ".cache" / "huggingface"
        standard.mkdir(parents=True)
        (standard / "hub").symlink_to(scan_root / "hub")

        items, _, _ = self._scan_models(roots=(scan_root,))
        self.assertEqual([it.path for it in items if it.path.endswith(repo.name)], [str(repo)])

    def test_ollama_error_or_unparsable_output_becomes_unsure_and_missing_ollama_warns(self) -> None:
        scan_root = self.work_dir / "m-err"
        gguf = self._write_sparse_file(scan_root / "local.gguf", 2 * GiB, age_days=5)

        # 1. ollama list fails -> unsure item, loose gguf still reported, scan completes
        items_fail, _, _ = self._scan_models(
            roots=(scan_root,),
            extra_env={"FAKE_OLLAMA_EXIT": "1"},
        )
        by_path = {it.path: it for it in items_fail}
        self.assertIn(str(gguf), by_path)
        self.assertIn("//ollama/daemon", by_path)
        self.assertEqual(by_path["//ollama/daemon"].verdict, Verdict.KEEP)
        self.assertTrue(by_path["//ollama/daemon"].reason.startswith("unsure: "))

        # 2. Unparsable ollama list output -> unsure item
        items_bad, _, _ = self._scan_models(
            roots=(scan_root,),
            extra_env={"FAKE_OLLAMA_RAW_STDOUT": "garbage line without header\n"},
        )
        by_path_bad = {it.path: it for it in items_bad}
        self.assertIn("//ollama/daemon", by_path_bad)
        self.assertTrue(by_path_bad["//ollama/daemon"].reason.startswith("unsure: "))

        # 3. Timeout on ollama list -> unsure item
        items_timeout, _, _ = self._scan_models(
            roots=(scan_root,),
            extra_env={"FAKE_OLLAMA_SLEEP": "0.5"},
            timeout=0.1,
        )
        by_path_to = {it.path: it for it in items_timeout}
        self.assertIn("//ollama/daemon", by_path_to)
        self.assertTrue(by_path_to["//ollama/daemon"].reason.startswith("unsure: "))

        # 4. du timeout on HF hub entry -> unsure item while rest continues
        hf_hub = self.home / ".cache" / "huggingface" / "hub"
        hf_model = hf_hub / "models--org--slow"
        self.write_sized_file(hf_model / "blobs" / "b1", 1024, age_days=10)
        items_hf_to, _, _ = self._scan_models(
            roots=(scan_root,),
            extra_env={"FAKE_DU_SLEEP": "0.5"},
            timeout=0.1,
        )
        by_path_hf = {it.path: it for it in items_hf_to}
        self.assertIn(str(hf_model), by_path_hf)
        self.assertEqual(by_path_hf[str(hf_model)].verdict, Verdict.KEEP)
        self.assertTrue(by_path_hf[str(hf_model)].reason.startswith("unsure: "))

        # 5. Missing ollama on PATH -> warning + loose gguf still reported
        no_ollama_bin = self.tmp / "no-ollama-bin"
        no_ollama_bin.mkdir()
        for tool in ("lsof", "du", "df"):
            shutil.copy2(self.bin_dir / tool, no_ollama_bin / tool)
        items_missing, _, ctx = self._scan_models(
            roots=(scan_root,),
            extra_env={"PATH": str(no_ollama_bin)},
        )
        by_path_missing = {it.path: it for it in items_missing}
        self.assertIn(str(gguf), by_path_missing)
        self.assertTrue(
            any("ollama" in w.lower() and "not installed" in w.lower() for w in ctx.warnings)
        )

    def test_d8_only_allowlisted_ollama_argv_and_no_mutating_words_in_models_py(self) -> None:
        self._scan_models(
            roots=(self.work_dir,),
            ollama_models=[{"name": "phi3:mini", "id": "111", "size": "2.2 GB", "modified": "1 day ago"}],
        )
        argvs = self._read_ollama_argvs()
        self.assertEqual(argvs, [["list"]])
        for raw in argvs:
            self.assertTrue(is_allowed_argv(["ollama", *raw]))

        models_src = SRC_ROOT / "sweepsmith" / "providers" / "models.py"
        text = models_src.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(models_src))
        for node in ast.walk(tree):
            if isinstance(node, (ast.List, ast.Tuple)):
                str_elems = [
                    elt.value
                    for elt in node.elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                ]
                for s in str_elems:
                    self.assertNotIn(
                        s.lower(),
                        FORBIDDEN_ARGV_WORDS,
                        f"forbidden command word {s!r} in list/tuple literal in models.py",
                    )
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"
            ):
                for arg in node.args:
                    for sub in ast.walk(arg):
                        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                            words = set(sub.value.lower().replace("-", " ").split())
                            bad = words & FORBIDDEN_ARGV_WORDS
                            self.assertFalse(
                                bad,
                                f"forbidden word {bad} in runner.run call in models.py",
                            )

    def test_cli_scan_json_includes_models_without_touching_real_home(self) -> None:
        scan_root = self.work_dir / "cli-models"
        self._write_sparse_file(scan_root / "team-a" / "model.gguf", 2 * GiB, age_days=3)
        self._write_ollama_state(
            [{"name": "mistral:7b", "id": "999", "size": "4.1 GB", "modified": "5 days ago"}]
        )
        env = dict(
            self.env,
            PYTHONPATH=str(SRC_ROOT),
            FAKE_OLLAMA_STATE=str(self.ollama_state_file),
            FAKE_OLLAMA_LOG=str(self.ollama_log_file),
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "scan",
                "--root",
                str(scan_root),
                "--home",
                str(self.home),
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["candidate_items"], 0)
        self.assertEqual(payload["totals_by_category"]["models"]["count"], 2)

    def test_empty_path_does_not_fall_back_to_host_env_path(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": str(self.bin_dir)}):
            items, _, ctx = self._scan_models(
                roots=(self.work_dir,),
                extra_env={"PATH": ""},
            )
        self.assertFalse(any(it.path.startswith("//ollama/") for it in items))
        self.assertTrue(
            any("ollama: not installed" in w for w in ctx.warnings),
            ctx.warnings,
        )
        self.assertFalse(self.ollama_log_file.exists())


if __name__ == "__main__":
    unittest.main()
