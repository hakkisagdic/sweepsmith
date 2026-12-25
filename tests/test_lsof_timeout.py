"""Tests for the lsof time limit of the in-use check (option, machine.toml key, reporting)."""

from __future__ import annotations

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
from sweepsmith.config import load_machine_config
from sweepsmith.inuse import InUseChecker
from sweepsmith.run import Runner, RunResult


class _SilentLsofRunner(Runner):
    """Runner whose lsof never answers; records the limit given to the in-use check."""

    limits: list[float | None] = []

    def run(self, argv, *, timeout=None, cwd=None) -> RunResult:
        if argv[0] != "lsof":
            return super().run(argv, timeout=timeout, cwd=cwd)
        if list(argv) == ["lsof", "-nP", "-F", "n"]:
            self.limits.append(timeout)
        return RunResult(
            argv=tuple(argv),
            returncode=None,
            stdout="",
            stderr="",
            ok=False,
            unsure=True,
            reason="lsof timed out",
            timed_out=True,
        )


class TestLsofTimeout(helpers.SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        helpers._write_executable(self.bin_dir / "docker", "#!/bin/sh\nexit 1\n")
        self.root = self.work_dir / "limit-root"
        proj = self.root / "crate"
        self.write_sized_file(proj / "Cargo.toml", 32, age_days=10)
        self.write_sized_file(proj / "target" / "debug" / "lib.rlib", 4096, age_days=10)
        self.set_tree_age(proj, 10)
        self.target = proj / "target"
        _SilentLsofRunner.limits = []

    def _cli(self, command: str, *extra: str, silent: bool = True) -> tuple[int, str, str]:
        argv = [
            command,
            "--root",
            str(self.root),
            "--home",
            str(self.home),
            "--state-dir",
            str(self.state_dir),
            *extra,
        ]
        out, err = io.StringIO(), io.StringIO()
        runner_cls = _SilentLsofRunner if silent else Runner
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            mock.patch(f"sweepsmith.commands.{command}.Runner", runner_cls),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _machine(self, text: str) -> Path:
        path = self.config_dir / "machine.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def test_option_sets_limit_and_reached_limit_keeps_item_with_reason(self) -> None:
        rc, out, err = self._cli("scan", "--json", "--lsof-timeout", "45")
        self.assertEqual(rc, 0, err)
        self.assertEqual(_SilentLsofRunner.limits, [45.0])

        payload = json.loads(out)
        item = next(it for it in payload["items"] if it["path"] == str(self.target))
        self.assertEqual(item["verdict"], "keep")
        self.assertEqual(item["reason"], "unsure: lsof did not answer in 45 s (timed out)")
        self.assertEqual(payload["summary"]["candidate_items"], 0)
        messages = [w for w in payload["warnings"] if "lsof did not answer in 45 s" in w]
        self.assertEqual(len(messages), 1, payload["warnings"])
        self.assertIn("--lsof-timeout", messages[0])

    def test_machine_key_sets_limit_option_wins_and_default_is_ten(self) -> None:
        machine = str(self._machine("lsof_timeout_seconds = 30\n"))
        self.assertEqual(self._cli("scan", "--machine", machine)[0], 0)
        self.assertEqual(
            self._cli("scan", "--machine", machine, "--lsof-timeout", "90")[0], 0
        )
        self.assertEqual(self._cli("scan")[0], 0)
        self.assertEqual(_SilentLsofRunner.limits, [30.0, 90.0, 10.0])

    def test_out_of_range_values_are_refused(self) -> None:
        for bad in ("0", "0.5", "601", "-1", "nan", "inf", "abc"):
            with self.subTest(option=bad):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
                    cli.main(["scan", f"--lsof-timeout={bad}"])
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("argument --lsof-timeout:", err.getvalue())

        for bad in ("0", "601", "nan", "true", '"60"'):
            with self.subTest(machine_value=bad):
                warnings: list[str] = []
                cfg = load_machine_config(
                    self._machine(f"lsof_timeout_seconds = {bad}\n"),
                    home=self.home,
                    warnings=warnings,
                )
                self.assertEqual(cfg.lsof_timeout_seconds, 10.0)
                self.assertEqual(len(warnings), 1)
                self.assertIn("lsof_timeout_seconds must be a number from 1 to 600", warnings[0])

    def test_plan_json_explains_empty_plan_and_apply_moves_nothing(self) -> None:
        rc, plan_text, err = self._cli("plan", "--json", silent=False)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(plan_text)["total_items"], 1)
        plan_path = self.tmpdir / "plan.json"
        plan_path.write_text(plan_text, encoding="utf-8")

        rc, out, err = self._cli("plan", "--json", "--lsof-timeout", "20")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["plan"], [])
        self.assertIn("lsof did not answer in 20 s", err)

        rc, out, err = self._cli(
            "apply", "--plan", str(plan_path), "--yes", "--json", "--lsof-timeout", "20"
        )
        self.assertEqual(rc, 4, err)
        result = json.loads(out)
        self.assertEqual(result["moved_count"], 0)
        self.assertIn("lsof did not answer in 20 s", result["results"][0]["reason"])
        self.assertTrue(self.target.is_dir())

    def test_checker_applies_its_own_limit_to_a_slow_lsof(self) -> None:
        runner = Runner(timeout=60.0, env={**self.env, "FAKE_LSOF_SLEEP": "5"})
        checker = InUseChecker(runner, lsof_timeout=0.1)
        for status in (checker.check(self.target), checker.check_cwd(self.target)):
            self.assertTrue(status.unsure)
            self.assertEqual(status.reason, "lsof did not answer in 0.1 s (timed out)")
        self.assertIn("lsof_timeout_seconds", checker.timeout_warning)


if __name__ == "__main__":
    unittest.main()
