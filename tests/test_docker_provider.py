"""Tests for the read-only Docker provider (D1-D6, D8-D9)."""

import ast
import json
import os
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
from sweepsmith.providers.docker import DockerProvider
from sweepsmith.report import build_report, format_json, format_text
from sweepsmith.run import DEFAULT_TIMEOUT_SECONDS, Runner, is_allowed_argv

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
FORBIDDEN_ARGV_WORDS = frozenset({"rm", "rmi", "prune", "delete", "kill", "stop"})

GiB = 1024 ** 3
MiB = 1024 ** 2


class TestDockerProvider(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.docker_bin = self.bin_dir / "docker"
        fixture_lines = (FIXTURES_DIR / "fake-docker").read_text(encoding="utf-8").splitlines(keepends=True)
        fixture_lines[0] = f"#!{sys.executable}\n"
        self.docker_bin.write_text("".join(fixture_lines), encoding="utf-8")
        self.docker_bin.chmod(0o755)
        self.state_file = self.tmp / "docker-state.json"
        self.log_file = self.tmp / "docker-argv.log"

    def _write_state(self, state: dict) -> None:
        self.state_file.write_text(json.dumps(state), encoding="utf-8")

    def _scan_docker(
        self,
        *,
        state: dict | None = None,
        extra_env: dict[str, str] | None = None,
        owner: str | None = None,
        item: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        use_scan_all: bool = False,
        home: Path | None = None,
    ):
        if state is not None:
            self._write_state(state)
        env = dict(self.env)
        env["FAKE_DOCKER_STATE"] = str(self.state_file)
        env["FAKE_DOCKER_LOG"] = str(self.log_file)
        if extra_env:
            env.update(extra_env)

        runner = Runner(timeout=timeout, env=env)
        inuse = InUseChecker(runner)
        ctx = ScanContext(
            roots=(self.work_dir,),
            rules=(),
            machine=MachineConfig(),
            runner=runner,
            inuse=inuse,
            now=self.now,
            home=home or self.home,
            state_dir=self.state_dir,
            env=env,
        )
        provider = DockerProvider(owner=owner, item=item)
        if use_scan_all:
            items = scan_all(ctx, providers=[provider])
        else:
            items = list(provider.scan(ctx))
        report = build_report(items, roots=ctx.roots, warnings=ctx.warnings)
        return items, report, ctx

    def _read_logged_argvs(self) -> list[list[str]]:
        if not self.log_file.exists():
            return []
        lines = [ln for ln in self.log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        return [json.loads(ln) for ln in lines]

    def test_d1_running_paused_restarting_containers_never_listed_as_removable(self) -> None:
        state = {
            "containers": [
                {
                    "ID": "c_running_ours",
                    "Names": "app-live",
                    "Image": "myapp:latest",
                    "ImageID": "sha256:imglive",
                    "State": "running",
                    "Status": "Up 3 hours",
                    "SizeBytes": 250 * MiB,
                    "CreatedAt": "2026-11-10T10:00:00Z",
                    "Labels": {"sweepsmith.owner": "session-a", "sweepsmith.item": "item-1"},
                },
                {
                    "ID": "c_paused",
                    "Names": "app-paused",
                    "Image": "helper:v1",
                    "State": "paused",
                    "Status": "Up 2 hours (Paused)",
                    "SizeBytes": 50 * MiB,
                    "CreatedAt": "2026-11-10T10:00:00Z",
                    "Labels": {"sweepsmith.item": "item-1"},
                },
                {
                    "ID": "c_restarting",
                    "Names": "app-restarting",
                    "Image": "worker:v1",
                    "State": "restarting",
                    "Status": "Restarting (1) 5 seconds ago",
                    "SizeBytes": 25 * MiB,
                    "CreatedAt": "2026-11-10T10:00:00Z",
                    "Labels": {"sweepsmith.item": "item-1"},
                },
            ],
            "images": [
                {
                    "ID": "sha256:imglive",
                    "Repository": "myapp",
                    "Tag": "latest",
                    "SizeBytes": 1 * GiB,
                    "CreatedAt": "2026-11-01T10:00:00Z",
                    "Labels": {"sweepsmith.item": "item-1"},
                }
            ],
            "volumes": [],
            "build_cache": {},
        }
        items, report, _ = self._scan_docker(state=state, owner="session-a", item="item-1")

        # D1: Running/paused/restarting containers are never candidates and not listed at all.
        self.assertFalse(any(it.kind == "container" for it in items))
        self.assertFalse(any("app-live" in it.path or "c_running_ours" in it.path for it in items))
        self.assertFalse(any(it.verdict == Verdict.CANDIDATE for it in items))
        self.assertEqual(report.summary["candidate_items"], 0)

        # The image backing the running container must not be classed regenerable.
        img_items = [it for it in items if it.kind == "image"]
        self.assertEqual(len(img_items), 1)
        self.assertEqual(img_items[0].cls, Cls.FOREIGN)
        self.assertEqual(img_items[0].verdict, Verdict.KEEP)

    def test_d2_foreign_and_unlabelled_containers_and_images_report_only(self) -> None:
        state = {
            "containers": [
                {
                    "ID": "c_other_owner",
                    "Names": "other-svc",
                    "Image": "other:v1",
                    "State": "exited",
                    "Status": "Exited (0) 2 days ago",
                    "SizeBytes": 120 * MiB,
                    "CreatedAt": "2026-11-15T10:00:00Z",
                    "Labels": {"sweepsmith.owner": "session-other", "sweepsmith.item": "item-99"},
                },
                {
                    "ID": "c_unlabelled",
                    "Names": "plain-ctr",
                    "Image": "alpine:latest",
                    "State": "exited",
                    "Status": "Exited (0) 4 days ago",
                    "SizeBytes": 20 * MiB,
                    "CreatedAt": "2026-11-12T10:00:00Z",
                    "Labels": {},
                },
            ],
            "images": [
                {
                    "ID": "sha256:imgother",
                    "Repository": "other",
                    "Tag": "v1",
                    "SizeBytes": 400 * MiB,
                    "CreatedAt": "2026-11-14T10:00:00Z",
                    "Labels": {"sweepsmith.owner": "session-other"},
                },
                {
                    "ID": "sha256:imgplain",
                    "Repository": "alpine",
                    "Tag": "latest",
                    "SizeBytes": 8 * MiB,
                    "CreatedAt": "2026-11-10T10:00:00Z",
                    "Labels": {},
                },
            ],
            "volumes": [],
            "build_cache": {},
        }
        items, report, _ = self._scan_docker(
            state=state, owner="session-mine", item="item-mine"
        )
        by_path = {it.path: it for it in items}

        c_other = by_path["//docker/container/other-svc"]
        self.assertEqual(c_other.cls, Cls.FOREIGN)
        self.assertEqual(c_other.verdict, Verdict.KEEP)
        self.assertEqual(c_other.verdict_label, "keep (report only: Docker store)")
        self.assertEqual(c_other.action, ActionSpec(ActionKind.REPORT))
        self.assertEqual(c_other.owner, "session-other")
        self.assertEqual(c_other.size_bytes, 120 * MiB)

        c_plain = by_path["//docker/container/plain-ctr"]
        self.assertEqual(c_plain.cls, Cls.FOREIGN)
        self.assertEqual(c_plain.verdict, Verdict.KEEP)
        self.assertEqual(c_plain.action, ActionSpec(ActionKind.REPORT))
        self.assertIsNone(c_plain.owner)

        i_other = by_path["//docker/image/other:v1"]
        self.assertEqual(i_other.cls, Cls.FOREIGN)
        self.assertEqual(i_other.owner, "session-other")
        self.assertEqual(i_other.verdict, Verdict.KEEP)
        self.assertEqual(i_other.action, ActionSpec(ActionKind.REPORT))

        i_plain = by_path["//docker/image/alpine:latest"]
        self.assertEqual(i_plain.cls, Cls.FOREIGN)
        self.assertIsNone(i_plain.owner)
        self.assertEqual(i_plain.verdict, Verdict.KEEP)

        text = format_text(report)
        self.assertIn("session-other", text)

    def test_d3_stopped_container_and_image_with_our_label_regenerable_report_only(self) -> None:
        state = {
            "containers": [
                {
                    "ID": "c_mine",
                    "Names": "sweepsmith-test-runner",
                    "Image": "test-img:dev",
                    "State": "exited",
                    "Status": "Exited (0) 2 days ago",
                    "SizeBytes": 80 * MiB,
                    "CreatedAt": "2026-11-16T08:00:00Z",
                    "Labels": {"sweepsmith.item": "item-42", "sweepsmith.owner": "session-a"},
                }
            ],
            "images": [
                {
                    "ID": "sha256:imgmine",
                    "Repository": "test-img",
                    "Tag": "dev",
                    "SizeBytes": 600 * MiB,
                    "CreatedAt": "2026-11-15T08:00:00Z",
                    "Labels": {"sweepsmith.item": "item-42"},
                },
                {
                    "ID": "sha256:imgmine",
                    "Repository": "test-img",
                    "Tag": "alias",
                    "SizeBytes": 600 * MiB,
                    "CreatedAt": "2026-11-15T08:00:00Z",
                    "Labels": {"sweepsmith.item": "item-42"},
                },
            ],
            "volumes": [],
            "build_cache": {},
        }
        items, report, _ = self._scan_docker(
            state=state,
            extra_env={"SWEEPSMITH_ITEM": "item-42", "SWEEPSMITH_OWNER": "session-a"},
            use_scan_all=True,
        )
        by_kind = {it.kind: [x for x in items if x.kind == it.kind] for it in items}

        self.assertEqual(len(by_kind["container"]), 1)
        ctr = by_kind["container"][0]
        self.assertEqual(ctr.cls, Cls.REGENERABLE)
        self.assertEqual(ctr.verdict, Verdict.KEEP)
        self.assertEqual(ctr.verdict_label, "keep (report only: Docker store)")
        self.assertEqual(ctr.action, ActionSpec(ActionKind.REPORT))
        self.assertEqual(ctr.category, "docker")
        self.assertEqual(ctr.owner, "session-a")
        self.assertEqual(ctr.size_bytes, 80 * MiB)

        # Multi-tagged image with identical ID is deduplicated into one item
        self.assertEqual(len(by_kind["image"]), 1)
        img = by_kind["image"][0]
        self.assertEqual(img.cls, Cls.REGENERABLE)
        self.assertEqual(img.verdict, Verdict.KEEP)
        self.assertEqual(img.verdict_label, "keep (report only: Docker store)")
        self.assertEqual(img.action, ActionSpec(ActionKind.REPORT))
        self.assertEqual(img.category, "docker")
        self.assertEqual(img.size_bytes, 600 * MiB)
        self.assertEqual(img.owner, "session-a")
        self.assertEqual(report.summary["candidate_items"], 0)

    def test_d4_volumes_always_authored_and_report_only_regardless_of_labels(self) -> None:
        state = {
            "containers": [],
            "images": [],
            "volumes": [
                {
                    "Name": "vol-ours",
                    "Driver": "local",
                    "SizeBytes": 2 * GiB,
                    "Labels": {"sweepsmith.owner": "session-a", "sweepsmith.item": "item-42"},
                },
                {
                    "Name": "vol-other",
                    "Driver": "local",
                    "SizeBytes": 500 * MiB,
                    "Labels": {"sweepsmith.owner": "session-other"},
                },
                {
                    "Name": "vol-unlabelled",
                    "Driver": "local",
                    "SizeBytes": 100 * MiB,
                    "Labels": {},
                },
            ],
            "build_cache": {},
        }
        items, report, _ = self._scan_docker(
            state=state, owner="session-a", item="item-42"
        )
        self.assertEqual(len(items), 3)
        by_path = {it.path: it for it in items}

        for name, expected_owner, expected_size in (
            ("vol-ours", "session-a", 2 * GiB),
            ("vol-other", "session-other", 500 * MiB),
            ("vol-unlabelled", None, 100 * MiB),
        ):
            vol = by_path[f"//docker/volume/{name}"]
            self.assertEqual(vol.kind, "volume")
            self.assertEqual(vol.category, "docker")
            self.assertEqual(vol.cls, Cls.AUTHORED)
            self.assertEqual(vol.verdict, Verdict.KEEP)
            self.assertEqual(vol.verdict_label, "keep (report only: Docker store)")
            self.assertEqual(vol.action, ActionSpec(ActionKind.REPORT))
            self.assertEqual(vol.owner, expected_owner)
            self.assertEqual(vol.size_bytes, expected_size)
        self.assertEqual(report.summary["candidate_items"], 0)

    def test_d5_build_cache_reports_size_images_holding_note_and_prune_savings(self) -> None:
        state = {
            "containers": [],
            "images": [
                {
                    "ID": "sha256:baseimg",
                    "Repository": "builder",
                    "Tag": "base",
                    "SizeBytes": 1 * GiB,
                    "CreatedAt": "2026-11-01T00:00:00Z",
                    "Labels": {},
                }
            ],
            "volumes": [],
            "build_cache": {
                "Entries": [
                    {
                        "ID": "bc1",
                        "SizeBytes": 10 * GiB,
                        "InUse": True,
                        "Shared": True,
                        "CreatedAt": "2026-11-10T00:00:00Z",
                    },
                    {
                        "ID": "bc2",
                        "SizeBytes": 5 * GiB,
                        "InUse": False,
                        "Shared": False,
                        "CreatedAt": "2026-11-05T00:00:00Z",
                    },
                ],
                "TotalBytes": 15 * GiB,
                "ReclaimableBytes": 5 * GiB,
                "ActiveCount": 1,
            },
        }
        items, report, _ = self._scan_docker(state=state)
        bc_items = [it for it in items if it.kind == "build-cache"]
        self.assertEqual(len(bc_items), 1)
        bc = bc_items[0]

        self.assertEqual(bc.category, "docker")
        self.assertEqual(bc.cls, Cls.REGENERABLE)
        self.assertEqual(bc.verdict, Verdict.KEEP)
        self.assertEqual(bc.action, ActionSpec(ActionKind.REPORT))
        self.assertEqual(bc.size_bytes, 15 * GiB)
        self.assertIn("images still hold", bc.reason.lower())
        self.assertIn("prune would free", bc.reason.lower())
        self.assertIn("5.00 GiB", bc.reason)

        text_out = format_text(report)
        self.assertIn("images still hold", text_out.lower())
        self.assertIn("5.00 GiB", text_out)
        json_payload = json.loads(format_json(report))
        self.assertEqual(json_payload["summary"]["candidate_items"], 0)

    def test_d6_cli_error_timeout_and_bad_json_become_unsure_and_scan_finishes(self) -> None:
        # 1. Missing/stopped daemon (non-zero docker exit)
        items_err, _, _ = self._scan_docker(
            state={}, extra_env={"FAKE_DOCKER_EXIT": "1"}
        )
        self.assertGreaterEqual(len(items_err), 1)
        for it in items_err:
            self.assertEqual(it.verdict, Verdict.KEEP)
            self.assertTrue(it.reason.startswith("unsure: "), it.reason)
            self.assertTrue(it.verdict_label.startswith("keep (unsure: "))
            self.assertEqual(it.action, ActionSpec(ActionKind.REPORT))

        # 2. Unparsable JSON on system df while ps succeeds
        state = {
            "containers": [
                {
                    "ID": "c_stopped",
                    "Names": "stopped-one",
                    "Image": "img:1",
                    "State": "exited",
                    "SizeBytes": 10 * MiB,
                    "CreatedAt": "2026-11-10T00:00:00Z",
                    "Labels": {"sweepsmith.item": "item-1"},
                }
            ],
            "images": [],
            "volumes": [],
            "build_cache": {},
        }
        items_bad_json, _, _ = self._scan_docker(
            state=state,
            item="item-1",
            extra_env={
                "FAKE_DOCKER_RAW_SUBCMD": "system df",
                "FAKE_DOCKER_RAW_STDOUT": "{not valid json\n",
            },
        )
        self.assertTrue(any(it.path == "//docker/container/stopped-one" for it in items_bad_json))
        unsure_df = [it for it in items_bad_json if it.reason.startswith("unsure: ")]
        self.assertEqual(len(unsure_df), 1)
        self.assertEqual(unsure_df[0].verdict, Verdict.KEEP)

        # 3. Timeout on docker CLI
        items_timeout, _, _ = self._scan_docker(
            state={},
            extra_env={"FAKE_DOCKER_SLEEP": "0.5"},
            timeout=0.1,
        )
        self.assertTrue(any(it.reason.startswith("unsure: ") for it in items_timeout))

        # 4. Full CLI scan still finishes with exit 0 when docker fails
        scan_root = self.work_dir / "cli-d6"
        scan_root.mkdir()
        env = dict(
            self.env,
            PYTHONPATH=str(SRC_ROOT),
            FAKE_DOCKER_STATE=str(self.state_file),
            FAKE_DOCKER_EXIT="1",
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sweepsmith",
                "scan",
                "--root",
                str(scan_root),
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
        self.assertGreaterEqual(payload["summary"]["unsure_items"], 1)
        self.assertEqual(payload["summary"]["candidate_items"], 0)

    def test_d8_only_allowlisted_format_argvs_and_no_mutating_words_in_docker_py(self) -> None:
        state = {
            "containers": [
                {
                    "ID": "c_1",
                    "Names": "done-job",
                    "Image": "demo:1",
                    "State": "exited",
                    "SizeBytes": 10 * MiB,
                    "CreatedAt": "2026-11-15T00:00:00Z",
                    "Labels": {"sweepsmith.item": "it-1"},
                }
            ],
            "images": [
                {
                    "ID": "sha256:d1",
                    "Repository": "demo",
                    "Tag": "1",
                    "SizeBytes": 50 * MiB,
                    "CreatedAt": "2026-11-15T00:00:00Z",
                    "Labels": {"sweepsmith.item": "it-1"},
                }
            ],
            "volumes": [{"Name": "v1", "Driver": "local", "SizeBytes": 5 * MiB, "Labels": {}}],
            "build_cache": {"Entries": [{"ID": "b1", "SizeBytes": 100 * MiB, "InUse": False}]},
        }
        items, _, _ = self._scan_docker(state=state, item="it-1")
        self.assertTrue(items)
        for it in items:
            self.assertEqual(it.action.kind, ActionKind.REPORT)
            self.assertEqual(it.action.argv, ())

        argvs = self._read_logged_argvs()
        self.assertTrue(argvs)
        for raw_args in argvs:
            full_argv = ["docker", *raw_args]
            self.assertTrue(
                is_allowed_argv(full_argv),
                f"non-allowlisted docker argv recorded: {full_argv}",
            )
            self.assertTrue(
                any(a == "--format" or a.startswith("--format=") for a in raw_args),
                f"missing --format in docker argv: {full_argv}",
            )
            self.assertFalse(
                any(tok.lower() in FORBIDDEN_ARGV_WORDS for tok in raw_args),
                f"forbidden word in runtime docker argv: {full_argv}",
            )

        # Static AST verification on src/sweepsmith/providers/docker.py
        docker_src = SRC_ROOT / "sweepsmith" / "providers" / "docker.py"
        text = docker_src.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(docker_src))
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
                        f"forbidden command word {s!r} in list/tuple literal in docker.py",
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
                                f"forbidden word {bad} in runner.run call in docker.py",
                            )

    def test_d9_missing_docker_on_path_warns_not_installed_and_reports_nothing_else(self) -> None:
        no_docker_bin = self.tmp / "no-docker-bin"
        no_docker_bin.mkdir()
        for tool in ("lsof", "du", "df"):
            shutil.copy2(self.bin_dir / tool, no_docker_bin / tool)

        env_without_docker = dict(self.env, PATH=str(no_docker_bin))
        items, report, ctx = self._scan_docker(extra_env=env_without_docker)
        self.assertEqual(items, [])
        self.assertTrue(
            any("docker" in w.lower() and "not installed" in w.lower() for w in ctx.warnings),
            f"expected 'not installed' warning, got: {ctx.warnings}",
        )
        self.assertIn("not installed", format_text(report).lower())
        self.assertFalse(self.log_file.exists())

        scan_root = self.work_dir / "cli-d9"
        scan_root.mkdir()
        cli_env = dict(env_without_docker, PYTHONPATH=str(SRC_ROOT))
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
            env=cli_env,
            cwd=str(REPO_ROOT),
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["totals_by_category"]["docker"]["count"], 0)
        self.assertTrue(
            any("docker: not installed" in w for w in payload["warnings"]),
            payload["warnings"],
        )

    def test_buildx_du_fallback_when_system_df_lacks_cache_entries(self) -> None:
        # Simulate system df returning summary rows instead of verbose BuildCache array,
        # triggering `docker buildx du --format {{json .}}`.
        state = {
            "containers": [],
            "images": [],
            "volumes": [],
            "build_cache": {
                "Entries": [
                    {"ID": "bx1", "SizeBytes": 3 * GiB, "InUse": False, "CreatedAt": "2026-11-10T00:00:00Z"}
                ],
                "TotalBytes": 3 * GiB,
                "ReclaimableBytes": 3 * GiB,
                "ActiveCount": 0,
            },
        }
        summary_df = "\n".join(
            [
                json.dumps({"Type": "Images", "TotalCount": "0", "Active": "0", "Size": "0B", "Reclaimable": "0B"}),
                json.dumps({"Type": "Build Cache", "TotalCount": "1", "Active": "0", "Size": "3GB", "Reclaimable": "3GB"}),
            ]
        ) + "\n"
        items, _, _ = self._scan_docker(
            state=state,
            extra_env={
                "FAKE_DOCKER_RAW_SUBCMD": "system df",
                "FAKE_DOCKER_RAW_STDOUT": summary_df,
            },
        )
        bc_items = [it for it in items if it.kind == "build-cache"]
        self.assertEqual(len(bc_items), 1)
        self.assertEqual(bc_items[0].size_bytes, 3 * GiB)
        argvs = self._read_logged_argvs()
        self.assertTrue(any(a[:2] == ["buildx", "du"] for a in argvs))
        for raw in argvs:
            self.assertTrue(is_allowed_argv(["docker", *raw]))

    def _layered_images(self, sizes: list[dict[str, str]]) -> dict:
        """Two made-up images on one 500 MB base layer: 700 MB and 600 MB, 800 MB on disk."""
        images = [
            {
                "ID": "sha256:" + "a1" * 32,
                "Repository": "demo-app",
                "Tag": "1",
                "SizeBytes": 700_000_000,
                "CreatedAt": "2026-11-14T10:00:00Z",
            },
            {
                "ID": "sha256:" + "b2" * 32,
                "Repository": "demo-worker",
                "Tag": "1",
                "SizeBytes": 600_000_000,
                "CreatedAt": "2026-11-14T10:00:00Z",
            },
        ]
        for image, extra in zip(images, sizes, strict=True):
            image.update(extra)
        return {"containers": [], "images": images, "volumes": [], "build_cache": {}}

    def test_image_sizes_are_unique_sizes_so_shared_layers_do_not_count_twice(self) -> None:
        items, report, ctx = self._scan_docker(
            state=self._layered_images(
                [
                    {"UniqueSize": "200MB", "SharedSize": "500MB"},
                    {"UniqueSize": "100MB", "SharedSize": "500MB"},
                ]
            )
        )
        by_path = {it.path: it for it in items}
        app = by_path["//docker/image/demo-app:1"]
        self.assertEqual(app.size_bytes, 200_000_000)
        self.assertEqual(by_path["//docker/image/demo-worker:1"].size_bytes, 100_000_000)
        self.assertLessEqual(report.totals_by_category["docker"].bytes, 800_000_000)
        self.assertIn("report only: Docker store", app.reason)
        self.assertIn("more is shared with other images", app.reason)
        self.assertEqual(report.report_only.count, 2)
        self.assertFalse(any("shared layers" in w for w in ctx.warnings))

        # A fully shared image owns nothing: "0B" is an answer, not a missing value.
        items_zero, _, _ = self._scan_docker(
            state=self._layered_images(
                [
                    {"UniqueSize": "0B", "SharedSize": "700MB"},
                    {"UniqueSize": "100MB", "SharedSize": "500MB"},
                ]
            )
        )
        sizes = {it.path: it.size_bytes for it in items_zero}
        self.assertEqual(sizes["//docker/image/demo-app:1"], 0)

    def test_missing_unique_image_sizes_are_announced(self) -> None:
        items, _, ctx = self._scan_docker(state=self._layered_images([{}, {}]))
        self.assertEqual(
            sorted(it.size_bytes for it in items if it.kind == "image"),
            [600_000_000, 700_000_000],
        )
        self.assertTrue(
            any("may count shared layers twice" in w for w in ctx.warnings), ctx.warnings
        )

    def test_scan_all_preserves_virtual_refs_even_when_cwd_is_dotdir_under_home(self) -> None:
        dot_cwd = self.home / ".polyctl" / "worktree"
        dot_cwd.mkdir(parents=True)
        old_cwd = os.getcwd()
        os.chdir(dot_cwd)
        self.addCleanup(os.chdir, old_cwd)

        state = {
            "containers": [
                {
                    "ID": "c_dot",
                    "Names": ".env-test",
                    "Image": "img:1",
                    "State": "exited",
                    "SizeBytes": 12 * MiB,
                    "CreatedAt": "2026-11-15T00:00:00Z",
                    "Labels": {"sweepsmith.item": "it-dot"},
                }
            ],
            "images": [],
            "volumes": [],
            "build_cache": {},
        }
        items, _, _ = self._scan_docker(
            state=state, item="it-dot", use_scan_all=True, home=self.home
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].cls, Cls.REGENERABLE)

    def test_empty_path_does_not_fall_back_to_host_env_path(self) -> None:
        with mock.patch.dict(os.environ, {"PATH": str(self.bin_dir)}):
            items, _, ctx = self._scan_docker(extra_env={"PATH": ""})
        self.assertEqual(items, [])
        self.assertTrue(
            any("docker: not installed" in w for w in ctx.warnings),
            ctx.warnings,
        )
        self.assertFalse(self.log_file.exists())


if __name__ == "__main__":
    unittest.main()
