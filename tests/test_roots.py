"""Tests for dot-folder roots, machine report_only globs, and worktree hot/cwd checks."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

try:
    import fakegit
    import helpers
except ImportError:  # pragma: no cover
    from tests import fakegit, helpers

from sweepsmith import cli
from sweepsmith.config import MachineConfig, load_machine_config
from sweepsmith.engine import evaluate_fs_candidate
from sweepsmith.inuse import InUseChecker
from sweepsmith.model import ActionKind, ActionSpec, Cls, ScanContext, Verdict
from sweepsmith.run import Runner

MiB = 1024 * 1024


class TestMachineConfigRootsAndReportOnly(helpers.SandboxTestCase):
    def test_valid_roots_report_only_worktree_roots_and_hot_hours(self) -> None:
        self.assertEqual(MachineConfig().hot_hours, 3.0)
        self.assertEqual(MachineConfig().warm_days, 3.0)
        self.assertEqual(MachineConfig().idle_days, 14.0)
        self.assertFalse(MachineConfig().purge_enabled)

        machine_file = self.config_dir / "machine.toml"
        machine_file.write_text(
            """
roots = ["~/.lane-store/wt", "/tmp/shared"]
report_only = ["/tmp/abs/*", "~/other/*", "rel-other/*"]
worktree_roots = ["~/.lane-store/wt"]
hot_hours = 6
warm_days = 2.5
idle_days = 10
""",
            encoding="utf-8",
        )
        warnings: list[str] = []
        cfg = load_machine_config(machine_file, home=self.home, warnings=warnings)
        self.assertEqual(warnings, [])
        self.assertEqual(
            cfg.roots,
            (self.home / ".lane-store" / "wt", Path("/tmp/shared")),
        )
        self.assertEqual(
            cfg.report_only,
            (
                os.path.normpath("/tmp/abs/*"),
                os.path.normpath(str(self.home / "other" / "*")),
                os.path.normpath(str(self.home / "rel-other" / "*")),
            ),
        )
        self.assertEqual(cfg.worktree_roots, (self.home / ".lane-store" / "wt",))
        self.assertEqual(cfg.hot_hours, 6.0)
        self.assertEqual(cfg.warm_days, 2.5)
        self.assertEqual(cfg.idle_days, 10.0)

        zero_file = self.config_dir / "zero-activity.toml"
        zero_file.write_text("warm_days = 0\nidle_days = 0\n", encoding="utf-8")
        zero_warnings: list[str] = []
        zero_cfg = load_machine_config(zero_file, home=self.home, warnings=zero_warnings)
        self.assertEqual(zero_warnings, [])
        self.assertEqual(zero_cfg.warm_days, 0.0)
        self.assertEqual(zero_cfg.idle_days, 0.0)

    def test_invalid_report_only_worktree_roots_and_hot_hours_warn_without_crash(
        self,
    ) -> None:
        bad_report_cases = [
            'report_only = "other/*"\n',
            "report_only = [123]\n",
            'report_only = ["", "~/other/*"]\n',
        ]
        for idx, body in enumerate(bad_report_cases):
            with self.subTest(case=idx):
                cfg_path = self.config_dir / f"bad-ro-{idx}.toml"
                cfg_path.write_text(body, encoding="utf-8")
                warnings: list[str] = []
                cfg = load_machine_config(cfg_path, home=self.home, warnings=warnings)
                self.assertEqual(len(warnings), 1)
                self.assertIn("report_only", warnings[0])
                if idx < 2:
                    self.assertEqual(cfg.report_only, ())
                else:
                    self.assertEqual(
                        cfg.report_only,
                        (os.path.normpath(str(self.home / "other" / "*")),),
                    )

        bad_wt_file = self.config_dir / "bad-wt.toml"
        bad_wt_file.write_text('worktree_roots = "~/.lane-store/wt"\n', encoding="utf-8")
        wt_warnings: list[str] = []
        wt_cfg = load_machine_config(bad_wt_file, home=self.home, warnings=wt_warnings)
        self.assertEqual(wt_cfg.worktree_roots, ())
        self.assertEqual(len(wt_warnings), 1)
        self.assertIn("worktree_roots", wt_warnings[0])

        for idx, hot_line in enumerate(
            ("hot_hours = true\n", "hot_hours = -1\n", 'hot_hours = "bad"\n')
        ):
            with self.subTest(hot_case=idx):
                hot_file = self.config_dir / f"bad-hot-{idx}.toml"
                hot_file.write_text(hot_line, encoding="utf-8")
                hot_warnings: list[str] = []
                hot_cfg = load_machine_config(
                    hot_file, home=self.home, warnings=hot_warnings
                )
                self.assertEqual(hot_cfg.hot_hours, 3.0)
                self.assertEqual(len(hot_warnings), 1)
                self.assertIn("hot_hours", hot_warnings[0])

        for key, default_val in (("warm_days", 3.0), ("idle_days", 14.0)):
            for idx, bad_val in enumerate(("true", "-1", '"bad"', "nan", "inf")):
                with self.subTest(key=key, case=idx):
                    bad_file = self.config_dir / f"bad-{key}-{idx}.toml"
                    bad_file.write_text(f"{key} = {bad_val}\n", encoding="utf-8")
                    bad_warnings: list[str] = []
                    bad_cfg = load_machine_config(
                        bad_file, home=self.home, warnings=bad_warnings
                    )
                    self.assertEqual(getattr(bad_cfg, key), default_val)
                    self.assertEqual(len(bad_warnings), 1)
                    self.assertIn(key, bad_warnings[0])

        activity_table = self.config_dir / "activity-table.toml"
        activity_table.write_text("[activity]\nwarm_days = 5\n", encoding="utf-8")
        tbl_warnings: list[str] = []
        tbl_cfg = load_machine_config(
            activity_table, home=self.home, warnings=tbl_warnings
        )
        self.assertEqual(tbl_cfg.warm_days, 3.0)
        self.assertEqual(len(tbl_warnings), 1)
        self.assertIn("activity", tbl_warnings[0])

        purge_on = self.config_dir / "purge-on.toml"
        purge_on.write_text("purge_enabled = true\n", encoding="utf-8")
        purge_on_warnings: list[str] = []
        purge_on_cfg = load_machine_config(
            purge_on, home=self.home, warnings=purge_on_warnings
        )
        self.assertEqual(purge_on_warnings, [])
        self.assertTrue(purge_on_cfg.purge_enabled)

        for idx, bad_purge in enumerate(('purge_enabled = "true"\n', "purge_enabled = 1\n")):
            with self.subTest(purge_case=idx):
                bad_purge_file = self.config_dir / f"bad-purge-{idx}.toml"
                bad_purge_file.write_text(bad_purge, encoding="utf-8")
                bad_purge_warnings: list[str] = []
                bad_purge_cfg = load_machine_config(
                    bad_purge_file, home=self.home, warnings=bad_purge_warnings
                )
                self.assertFalse(bad_purge_cfg.purge_enabled)
                self.assertEqual(len(bad_purge_warnings), 1)
                self.assertIn("purge_enabled", bad_purge_warnings[0])


class TestDotFolderRootsReportOnlyAndHotWorktrees(helpers.SandboxTestCase):
    def _invoke_cli(
        self,
        argv: list[str],
        *,
        extra_env: dict[str, str] | None = None,
        bin_dir: Path | None = None,
    ) -> tuple[int, str, str]:
        env = dict(self.env)
        if bin_dir is not None:
            env["PATH"] = f"{bin_dir}:{self.sys_bin}"
        if extra_env:
            env.update(extra_env)
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _make_cwd_lsof_bin(
        self,
        name: str,
        *,
        cwd_by_pid: dict[int, Path] | None = None,
        open_paths: tuple[Path, ...] = (),
    ) -> Path:
        custom_bin = self.tmp / name
        custom_bin.mkdir(parents=True, exist_ok=True)
        for tool in ("du", "df", "ps", "launchctl"):
            shutil.copy2(self.bin_dir / tool, custom_bin / tool)

        cwd_map = {str(pid): str(p) for pid, p in (cwd_by_pid or {}).items()}
        open_list = [str(p) for p in open_paths]
        lsof_script = custom_bin / "lsof"
        lsof_script.write_text(
            f"""#!{sys.executable}
import json, sys
cwd_map = json.loads({json.dumps(json.dumps(cwd_map))})
open_list = json.loads({json.dumps(json.dumps(open_list))})
args = sys.argv[1:]
if "-d" in args and "cwd" in args:
    for pid, cwd in sorted(cwd_map.items()):
        sys.stdout.write(f"p{{pid}}\\nn{{cwd}}\\n")
elif "-iTCP" in args:
    pass
else:
    if open_list:
        sys.stdout.write("p9999\\n")
        for p in open_list:
            sys.stdout.write(f"n{{p}}\\n")
sys.exit(0)
""",
            encoding="utf-8",
        )
        lsof_script.chmod(0o755)
        return custom_bin

    def _make_node_project(
        self,
        proj_dir: Path,
        *,
        size_bytes: int = 55 * MiB,
        age_days: float = 20.0,
    ) -> Path:
        self.write_sized_file(proj_dir / "package.json", 64, age_days=age_days)
        self.write_sized_file(
            proj_dir / "node_modules" / "pkg" / "bundle.bin",
            size_bytes,
            age_days=age_days,
        )
        self.set_tree_age(proj_dir, age_days)
        return proj_dir

    def test_check1_explicit_dot_folder_root_cli_machine_non_root_and_unmerged_worktree(
        self,
    ) -> None:
        wt_root = self.home / ".lane-store" / "wt"
        w1 = self._make_node_project(wt_root / "w1")
        nm_path = str(w1 / "node_modules")

        # 1a. Explicit --root inside dot-folder makes node_modules a candidate
        rc, out, err = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--root",
                str(wt_root),
                "--json",
            ]
        )
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        by_path = {it["path"]: it for it in payload["items"]}
        self.assertIn(nm_path, by_path)
        self.assertEqual(by_path[nm_path]["verdict"], "candidate")
        self.assertEqual(by_path[nm_path]["rule_id"], "node-deps")

        # 1b. machine.toml roots = ["~/.lane-store/wt"] without --root
        machine_file = self.config_dir / "machine-roots.toml"
        machine_file.write_text('roots = ["~/.lane-store/wt"]\n', encoding="utf-8")
        rc_m, out_m, err_m = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--machine",
                str(machine_file),
                "--json",
            ]
        )
        self.assertEqual(rc_m, 0, err_m)
        by_path_m = {it["path"]: it for it in json.loads(out_m)["items"]}
        self.assertIn(nm_path, by_path_m)
        self.assertEqual(by_path_m[nm_path]["verdict"], "candidate")

        # 1c. Non-root dot-folder path remains hidden when scanning --root <home>
        rc_home, out_home, err_home = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--root",
                str(self.home),
                "--json",
            ]
        )
        self.assertEqual(rc_home, 0, err_home)
        home_paths = {it["path"] for it in json.loads(out_home)["items"]}
        self.assertNotIn(nm_path, home_paths)

        # 1d. Unmerged git worktree under dot-folder: worktree stays keep, artifact is candidate
        repo_parent = self.home / "repos"
        fake = fakegit.create_fake_repo(
            self.tmp / "git-remotes",
            "proj-a",
            home=self.home,
            base_env=self.env,
            repo_parent=repo_parent,
        )
        wt_unmerged = fake.add_worktree(
            wt_root / "w-unmerged", new_branch="feat-unmerged"
        )
        fake.commit_file(
            "package.json",
            '{"name":"proj-a"}\n',
            cwd=wt_unmerged,
            commit_ts=self.now - 20 * 86400,
        )
        self.write_sized_file(
            wt_unmerged / "node_modules" / "pkg" / "bundle.bin",
            55 * MiB,
            age_days=20,
        )
        fake.set_age_hours(wt_unmerged, 480.0, now=self.now)

        rc_git, out_git, err_git = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--root",
                str(repo_parent),
                "--root",
                str(wt_root),
                "--json",
            ]
        )
        self.assertEqual(rc_git, 0, err_git)
        git_payload = json.loads(out_git)
        wt_git_items = [
            it
            for it in git_payload["items"]
            if it["provider"] == "git"
            and it["kind"] == "worktree"
            and it["path"] == str(wt_unmerged)
        ]
        self.assertEqual(len(wt_git_items), 1)
        self.assertEqual(wt_git_items[0]["verdict"], "keep")
        self.assertIn("unmerged", wt_git_items[0]["reason"])

        fs_nm_items = [
            it
            for it in git_payload["items"]
            if it["provider"] == "fs"
            and it["path"] == str(wt_unmerged / "node_modules")
        ]
        self.assertEqual(len(fs_nm_items), 1)
        self.assertEqual(fs_nm_items[0]["verdict"], "candidate")

    def test_check2_sensitive_segments_protected_even_under_explicit_roots(self) -> None:
        ssh_key = self.home / ".ssh" / "id"
        self.write_sized_file(ssh_key, 2048, age_days=30)
        dot_env = self.home / ".lane-store" / ".env"
        self.write_sized_file(dot_env, 1024, age_days=30)

        for root, target in (
            (self.home / ".ssh", ssh_key),
            (self.home / ".lane-store", dot_env),
        ):
            rc, out, err = self._invoke_cli(
                [
                    "scan",
                    "--home",
                    str(self.home),
                    "--state-dir",
                    str(self.state_dir),
                    "--root",
                    str(root),
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, err)
            payload = json.loads(out)
            self.assertNotIn(str(target), {it["path"] for it in payload["items"]})

            runner = Runner(timeout=60.0, env=self.env)
            ctx = ScanContext(
                roots=(root,),
                rules=(),
                machine=MachineConfig(),
                runner=runner,
                inuse=InUseChecker(runner, home=self.home, roots=(root,)),
                now=self.now,
                home=self.home,
                state_dir=self.state_dir,
                env=self.env,
            )
            ev = evaluate_fs_candidate(
                path=target,
                kind="other",
                rule_id=None,
                cls=Cls.REGENERABLE,
                action=ActionSpec(ActionKind.RMTREE),
                undo="",
                prove=("not_open", "not_symlink", "inside_root"),
                min_age_days=0.0,
                min_size_mb=0.0,
                size_bytes=1024,
                size_unsure_reason=None,
                item_mtime=self.now - 30 * 86400,
                marker_mtimes=(),
                owner=None,
                ctx=ctx,
            )
            self.assertEqual(ev.verdict, Verdict.KEEP)
            self.assertEqual(ev.reason, "protected path")

    def test_check3_report_only_globs_precedence_and_report_totals(self) -> None:
        other_root = self.home / "other"
        p1 = self._make_node_project(other_root / "p1", size_bytes=55 * MiB, age_days=20)
        p10 = self._make_node_project(other_root / "p10", size_bytes=55 * MiB, age_days=20)
        p2_fresh = self._make_node_project(
            other_root / "p2", size_bytes=55 * MiB, age_days=1
        )

        for label, ro_value in (
            ("abs-star", f"{other_root}/p1"),
            ("tilde-star", "~/other/p1"),
            ("rel-star", "other/p1"),
        ):
            with self.subTest(pattern_mode=label):
                mc = self.config_dir / f"ro-{label}.toml"
                mc.write_text(
                    f'report_only = ["{ro_value}"]\n',
                    encoding="utf-8",
                )
                rc_json, out_json, err_json = self._invoke_cli(
                    [
                        "scan",
                        "--home",
                        str(self.home),
                        "--state-dir",
                        str(self.state_dir),
                        "--machine",
                        str(mc),
                        "--root",
                        str(other_root),
                        "--json",
                    ]
                )
                self.assertEqual(rc_json, 0, err_json)
                payload = json.loads(out_json)
                by_path = {it["path"]: it for it in payload["items"]}

                it_p1 = by_path[str(p1 / "node_modules")]
                self.assertEqual(it_p1["verdict"], "keep")
                self.assertIn("report only", it_p1["reason"])
                self.assertTrue(it_p1["verdict_label"].startswith("keep (report only:"))
                self.assertEqual(it_p1["action"], {"kind": "report", "argv": []})

                # Exact path glob other/p1 does NOT match sibling other/p10
                it_p10 = by_path[str(p10 / "node_modules")]
                self.assertEqual(it_p10["verdict"], "candidate")

                # Stronger keep reason (active) wins over report_only
                it_p2 = by_path[str(p2_fresh / "node_modules")]
                self.assertEqual(it_p2["verdict"], "keep")
                self.assertTrue(it_p2["reason"].startswith("active ("))
                self.assertNotIn("report only", it_p2["reason"])

                self.assertEqual(
                    payload["report_only"],
                    {"count": 1, "bytes": 55 * MiB},
                )

                rc_txt, out_txt, err_txt = self._invoke_cli(
                    [
                        "scan",
                        "--home",
                        str(self.home),
                        "--state-dir",
                        str(self.state_dir),
                        "--machine",
                        str(mc),
                        "--root",
                        str(other_root),
                    ]
                )
                self.assertEqual(rc_txt, 0, err_txt)
                self.assertIn("Report only: 1 items (55.00 MiB)", out_txt)

        # Wildcard glob report_only = ["<sb>/other/*"] covers all matching subdirs
        mc_wild = self.config_dir / "ro-wild.toml"
        mc_wild.write_text(f'report_only = ["{other_root}/*"]\n', encoding="utf-8")
        rc_w, out_w, err_w = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--machine",
                str(mc_wild),
                "--root",
                str(other_root),
                "--json",
            ]
        )
        self.assertEqual(rc_w, 0, err_w)
        w_payload = json.loads(out_w)
        w_by_path = {it["path"]: it for it in w_payload["items"]}
        self.assertEqual(w_by_path[str(p1 / "node_modules")]["verdict"], "keep")
        self.assertIn("report only", w_by_path[str(p1 / "node_modules")]["reason"])
        self.assertEqual(w_by_path[str(p10 / "node_modules")]["verdict"], "keep")
        self.assertIn("report only", w_by_path[str(p10 / "node_modules")]["reason"])
        self.assertEqual(w_payload["report_only"], {"count": 2, "bytes": 110 * MiB})

    def test_check4_worktree_hot_check_custom_hot_hours_and_process_cwd(self) -> None:
        wt_root = self.home / ".lane-store" / "wt"

        # Hot worktree: artifacts are old (20d) and large, one source file edited 10m ago
        w_hot = self._make_node_project(wt_root / "w-hot", size_bytes=55 * MiB, age_days=20)
        self.write_sized_file(w_hot / "pyproject.toml", 64, age_days=20)
        self.write_sized_file(w_hot / ".venv" / "lib" / "mod.py", 4096, age_days=20)
        self.write_sized_file(w_hot / "dist" / "app.js", 12 * MiB, age_days=20)
        self.set_tree_age(w_hot, 20)
        self.write_sized_file(w_hot / "src" / "edit.py", 128, age_days=10.0 / 1440.0)

        # 2h-old edit worktree: candidate with hot_hours=1 (and warm_days=0/idle_days=0), keep (lane hot) with hot_hours=3
        w_two_hr = self._make_node_project(
            wt_root / "w-two-hr", size_bytes=55 * MiB, age_days=20
        )
        self.write_sized_file(w_two_hr / "src" / "recent.py", 128, age_days=2.0 / 24.0)

        # Worktrees with active process cwd (sibling subdir and worktree root)
        w_cwd_sub = self._make_node_project(
            wt_root / "w-cwd-sub", size_bytes=55 * MiB, age_days=20
        )
        (w_cwd_sub / "src").mkdir(parents=True, exist_ok=True)
        self.set_tree_age(w_cwd_sub, 20)

        w_cwd_root = self._make_node_project(
            wt_root / "w-cwd-root", size_bytes=55 * MiB, age_days=20
        )
        self.set_tree_age(w_cwd_root, 20)

        custom_bin = self._make_cwd_lsof_bin(
            "cwd-lsof-bin",
            cwd_by_pid={
                41001: w_cwd_sub / "src",
                41002: w_cwd_root,
            },
        )

        mc_3h = self.config_dir / "wt-3h.toml"
        mc_3h.write_text(
            'worktree_roots = ["~/.lane-store/wt"]\nhot_hours = 3\n',
            encoding="utf-8",
        )
        rc_3, out_3, err_3 = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--machine",
                str(mc_3h),
                "--root",
                str(wt_root),
                "--json",
            ],
            bin_dir=custom_bin,
        )
        self.assertEqual(rc_3, 0, err_3)
        by_path_3 = {it["path"]: it for it in json.loads(out_3)["items"]}

        for art in (w_hot / "node_modules", w_hot / ".venv", w_hot / "dist"):
            it = by_path_3[str(art)]
            self.assertEqual(it["verdict"], "keep", art)
            self.assertEqual(it["reason"], "lane hot", art)
            self.assertEqual(it["verdict_label"], "keep (lane hot)", art)

        self.assertEqual(by_path_3[str(w_two_hr / "node_modules")]["verdict"], "keep")
        self.assertEqual(
            by_path_3[str(w_two_hr / "node_modules")]["reason"], "lane hot"
        )

        for cwd_wt in (w_cwd_sub, w_cwd_root):
            it_cwd = by_path_3[str(cwd_wt / "node_modules")]
            self.assertEqual(it_cwd["verdict"], "keep")
            self.assertIn("in use", it_cwd["reason"])

        # With hot_hours = 1 (and activity thresholds disabled), the 2h-old edit worktree is cold -> candidate
        mc_1h = self.config_dir / "wt-1h.toml"
        mc_1h.write_text(
            'worktree_roots = ["~/.lane-store/wt"]\nhot_hours = 1\nwarm_days = 0\nidle_days = 0\n',
            encoding="utf-8",
        )
        rc_1, out_1, err_1 = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--machine",
                str(mc_1h),
                "--root",
                str(wt_root),
                "--json",
            ],
            bin_dir=custom_bin,
        )
        self.assertEqual(rc_1, 0, err_1)
        by_path_1 = {it["path"]: it for it in json.loads(out_1)["items"]}
        self.assertEqual(
            by_path_1[str(w_two_hr / "node_modules")]["verdict"], "candidate"
        )
        self.assertEqual(by_path_1[str(w_hot / "node_modules")]["verdict"], "keep")
        self.assertEqual(by_path_1[str(w_hot / "node_modules")]["reason"], "lane hot")

    def test_checks5_and_7_plan_includes_cold_and_omits_report_only_hot_and_cwd(
        self,
    ) -> None:
        wt_root = self.home / ".lane-store" / "wt"
        other_root = self.home / "other"

        w_cold = self._make_node_project(wt_root / "w1", size_bytes=55 * MiB, age_days=20)
        p_report_only = self._make_node_project(
            other_root / "p1", size_bytes=55 * MiB, age_days=20
        )
        w_hot = self._make_node_project(
            wt_root / "w-hot", size_bytes=55 * MiB, age_days=20
        )
        self.write_sized_file(w_hot / "src" / "edit.py", 128, age_days=10.0 / 1440.0)
        w_cwd = self._make_node_project(
            wt_root / "w-cwd", size_bytes=55 * MiB, age_days=20
        )
        (w_cwd / "src").mkdir(parents=True, exist_ok=True)
        self.set_tree_age(w_cwd, 20)

        custom_bin = self._make_cwd_lsof_bin(
            "plan-cwd-bin",
            cwd_by_pid={42001: w_cwd / "src"},
        )
        machine_file = self.config_dir / "plan-machine.toml"
        machine_file.write_text(
            f'report_only = ["{other_root}/*"]\nworktree_roots = ["~/.lane-store/wt"]\n',
            encoding="utf-8",
        )

        rc_json, out_json, err_json = self._invoke_cli(
            [
                "plan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--machine",
                str(machine_file),
                "--root",
                str(wt_root),
                "--root",
                str(other_root),
                "--json",
            ],
            bin_dir=custom_bin,
        )
        self.assertEqual(rc_json, 0, err_json)
        plan_payload = json.loads(out_json)
        planned_paths = [entry["path"] for entry in plan_payload["plan"]]
        self.assertEqual(planned_paths, [str(w_cold / "node_modules")])

        rc_txt, out_txt, err_txt = self._invoke_cli(
            [
                "plan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--machine",
                str(machine_file),
                "--root",
                str(wt_root),
                "--root",
                str(other_root),
            ],
            bin_dir=custom_bin,
        )
        self.assertEqual(rc_txt, 0, err_txt)
        self.assertIn(str(w_cold / "node_modules"), out_txt)
        self.assertNotIn(str(p_report_only / "node_modules"), out_txt)
        self.assertNotIn(str(w_hot / "node_modules"), out_txt)
        self.assertNotIn(str(w_cwd / "node_modules"), out_txt)

    def test_check6_scan_and_plan_preserve_sandbox_mtimes_inodes_and_state_dir(
        self,
    ) -> None:
        wt_root = self.home / ".lane-store" / "wt"
        other_root = self.home / "other"
        self._make_node_project(wt_root / "w1", size_bytes=55 * MiB, age_days=20)
        self._make_node_project(other_root / "p1", size_bytes=55 * MiB, age_days=20)

        machine_file = self.config_dir / "ro-snapshot.toml"
        machine_file.write_text(
            f'report_only = ["{other_root}/*"]\nworktree_roots = ["~/.lane-store/wt"]\n',
            encoding="utf-8",
        )

        before_wt = helpers.snapshot_tree(wt_root)
        before_other = helpers.snapshot_tree(other_root)

        for subcmd in ("scan", "plan"):
            rc, _, err = self._invoke_cli(
                [
                    subcmd,
                    "--home",
                    str(self.home),
                    "--state-dir",
                    str(self.state_dir),
                    "--machine",
                    str(machine_file),
                    "--root",
                    str(wt_root),
                    "--root",
                    str(other_root),
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, err)

        self.assertEqual(before_wt, helpers.snapshot_tree(wt_root))
        self.assertEqual(before_other, helpers.snapshot_tree(other_root))
        self.assertEqual(list(self.state_dir.rglob("*")), [])

    def test_check8_symlink_escaping_dot_folder_root(self) -> None:
        wt_root = self.home / ".lane-store" / "wt"
        w1 = wt_root / "w1"
        w1.mkdir(parents=True, exist_ok=True)
        outside = self.tmp / "outside-secret"
        outside.mkdir(parents=True, exist_ok=True)
        self.write_sized_file(outside / "secret.txt", 4096, age_days=30)

        escape_link = w1 / "escape-link"
        escape_link.symlink_to(outside)

        rc, out, err = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--root",
                str(wt_root),
                "--json",
            ]
        )
        self.assertEqual(rc, 0, err)
        by_path = {it["path"]: it for it in json.loads(out)["items"]}
        self.assertIn(str(escape_link), by_path)
        item = by_path[str(escape_link)]
        self.assertEqual(item["verdict"], "keep")
        self.assertEqual(item["reason"], "symlink outside root")
        self.assertEqual(item["cls"], "foreign")
        self.assertNotIn(str(outside), by_path)
        self.assertNotIn(str(outside / "secret.txt"), by_path)

        # Escaping symlink directly under explicit dot-folder root (.lane-store)
        dot_parent = self.home / ".lane-store"
        wt_link = dot_parent / "wt-link"
        wt_link.symlink_to(outside)
        rc_r, out_r, err_r = self._invoke_cli(
            [
                "scan",
                "--home",
                str(self.home),
                "--state-dir",
                str(self.state_dir),
                "--root",
                str(dot_parent),
                "--json",
            ]
        )
        self.assertEqual(rc_r, 0, err_r)
        by_path_r = {it["path"]: it for it in json.loads(out_r)["items"]}
        self.assertIn(str(wt_link), by_path_r)
        self.assertEqual(by_path_r[str(wt_link)]["verdict"], "keep")
        self.assertEqual(by_path_r[str(wt_link)]["reason"], "symlink outside root")
        self.assertEqual(by_path_r[str(wt_link)]["cls"], "foreign")
        self.assertNotIn(str(outside), by_path_r)
        self.assertNotIn(str(outside / "secret.txt"), by_path_r)


if __name__ == "__main__":
    unittest.main()
