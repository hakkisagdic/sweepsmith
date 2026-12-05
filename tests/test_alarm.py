"""Offline unit tests for 24-hour disk alarm logic and `sweepsmith alarm` command."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import unittest
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.commands import alarm as alarm_cmd
from sweepsmith.config import MachineConfig
from sweepsmith.history import (
    HISTORY_CATEGORIES,
    AlarmReport,
    CategoryGrowth,
    SnapshotRecord,
    _append_free_space_log,
    _compute_top_growing_categories,
    _likely_owner_for_category,
    _load_free_space_log,
    _read_alarm_state,
    _select_24h_baseline_entry,
    _write_alarm_state,
    evaluate_alarm,
    format_alarm_json,
    format_alarm_text,
    measure_df_free_bytes,
)
from sweepsmith.run import RunResult, Runner
from sweepsmith.trashinfo import BYTES_PER_GB

GiB = BYTES_PER_GB


def _write_snapshot(
    scans_dir: Path,
    *,
    stamp: str,
    generated_at: str,
    category_bytes: dict[str, int],
    free_bytes: int | None = None,
    items: list[dict[str, object]] | None = None,
) -> Path:
    scans_dir.mkdir(parents=True, exist_ok=True)
    totals_by_category = {
        cat: {
            "count": 1 if byte_count > 0 else 0,
            "bytes": byte_count,
            "candidate_count": 0,
            "candidate_bytes": 0,
            "keep_count": 1 if byte_count > 0 else 0,
            "keep_bytes": byte_count,
        }
        for cat, byte_count in category_bytes.items()
    }
    total_bytes = sum(category_bytes.values())
    payload: dict[str, object] = {
        "schema_version": 1,
        "generated_at": generated_at,
        "roots": ["/tmp/fake-root"],
        "warnings": [],
        "summary": {
            "total_items": len(items) if items is not None else len(category_bytes),
            "total_bytes": total_bytes,
            "candidate_items": 0,
            "candidate_bytes": 0,
            "keep_items": len(category_bytes),
            "keep_bytes": total_bytes,
            "unsure_items": 0,
        },
        "totals_by_category": totals_by_category,
        "totals_by_class": {},
        "items": items if items is not None else [],
    }
    if free_bytes is not None:
        payload["free_bytes"] = free_bytes

    target = scans_dir / f"scan-{stamp}.json"
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


@dataclass(frozen=True)
class _RecordedNotifyCall:
    argv: tuple[str, ...]
    stdin_text: str
    env: dict[str, str]


class _FakeNotify:
    """In-memory notify_fn stub recording calls and returning RunResult."""

    def __init__(self, *, ok: bool = True, reason: str = "") -> None:
        self.ok = ok
        self.reason = reason or ("" if ok else "fake-notify exited with status 1")
        self.calls: list[_RecordedNotifyCall] = []

    def __call__(
        self,
        argv: Sequence[str],
        *,
        stdin_text: str = "",
        timeout: float = 10.0,
        env: Mapping[str, str] | None = None,
        cwd: Path | str | None = None,
    ) -> RunResult:
        del timeout, cwd
        argv_tuple = tuple(argv)
        self.calls.append(
            _RecordedNotifyCall(
                argv=argv_tuple,
                stdin_text=stdin_text,
                env=dict(env or {}),
            )
        )
        if self.ok:
            return RunResult(
                argv=argv_tuple,
                returncode=0,
                stdout="",
                stderr="",
                ok=True,
                unsure=False,
                reason="",
            )
        return RunResult(
            argv=argv_tuple,
            returncode=1,
            stdout="",
            stderr="err",
            ok=False,
            unsure=True,
            reason=self.reason,
        )


class _FakeRunner(Runner):
    """In-memory Runner stub returning a canned RunResult without executing subprocesses."""

    def __init__(self, result: RunResult) -> None:
        super().__init__()
        self._result = result
        self.calls: list[tuple[str, ...]] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        cwd: Path | str | None = None,
    ) -> RunResult:
        del timeout, cwd
        self.calls.append(tuple(argv))
        return self._result


class TestAlarmEvaluation(helpers.SandboxTestCase):
    """Unit tests for evaluate_alarm, deduplication, top categories, and formatting."""

    def _machine(
        self,
        *,
        alarm_gb: float = 60.0,
        notify_cmd: tuple[str, ...] = ("/fake/notify", "--tag", "disk"),
    ) -> MachineConfig:
        return MachineConfig(alarm_gb=alarm_gb, notify_cmd=notify_cmd)

    def test_drop_exceeding_limit_triggers_alarm_and_notifies_once(self) -> None:
        base_ts = datetime(2026, 11, 18, 3, 0, tzinfo=UTC)
        now_ts = datetime(2026, 11, 19, 3, 0, tzinfo=UTC)
        _append_free_space_log(
            self.state_dir / "free_space.jsonl",
            ts=base_ts,
            free_bytes=200 * GiB,
            warnings=[],
        )
        fake_notify = _FakeNotify(ok=True)
        machine = self._machine(alarm_gb=60.0)

        report = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            limit_gb=60.0,
            current_free_bytes=120 * GiB,
            now=now_ts,
            env={"PATH": "/usr/bin:/bin"},
            notify_fn=fake_notify,
        )

        self.assertTrue(report.triggered)
        self.assertTrue(report.notified)
        self.assertFalse(report.suppressed)
        self.assertEqual(report.alarm_date, "2026-11-19")
        self.assertEqual(report.baseline_free_bytes, 200 * GiB)
        self.assertEqual(report.current_free_bytes, 120 * GiB)
        self.assertEqual(report.free_lost_bytes, 80 * GiB)
        self.assertEqual(report.reason, "notified")

        self.assertEqual(len(fake_notify.calls), 1)
        call = fake_notify.calls[0]
        self.assertEqual(call.argv, ("/fake/notify", "--tag", "disk", report.message))
        self.assertEqual(call.stdin_text, report.message + "\n")
        self.assertEqual(call.env["SWEEPSMITH_ALARM_DATE"], "2026-11-19")
        self.assertEqual(call.env["SWEEPSMITH_ALARM_LOST_GB"], "80")
        self.assertEqual(call.env["SWEEPSMITH_ALARM_LIMIT_GB"], "60")
        self.assertEqual(call.env["SWEEPSMITH_ALARM_TOP_CATEGORIES"], "")
        self.assertEqual(call.env["SWEEPSMITH_ALARM_MESSAGE"], report.message)

        state_file = self.state_dir / "alarm-state.json"
        self.assertTrue(state_file.is_file())
        saved_state = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_state["last_alarm_date"], "2026-11-19")

    def test_drop_exceeding_limit_from_snapshots_without_current_free_bytes(self) -> None:
        scans_dir = self.state_dir / "scans"
        _write_snapshot(
            scans_dir,
            stamp="20261118T030000Z",
            generated_at="2026-11-18T03:00:00Z",
            category_bytes={"docker": 10 * GiB},
            free_bytes=200 * GiB,
        )
        _write_snapshot(
            scans_dir,
            stamp="20261119T030000Z",
            generated_at="2026-11-19T03:00:00Z",
            category_bytes={"docker": 85 * GiB},
            free_bytes=125 * GiB,
        )
        fake_notify = _FakeNotify(ok=True)

        report = evaluate_alarm(
            state_dir=self.state_dir,
            machine=self._machine(alarm_gb=60.0),
            notify_fn=fake_notify,
        )

        self.assertTrue(report.triggered)
        self.assertTrue(report.notified)
        self.assertFalse(report.suppressed)
        self.assertEqual(report.alarm_date, "2026-11-19")
        self.assertEqual(report.free_lost_bytes, 75 * GiB)
        self.assertEqual(len(fake_notify.calls), 1)

        # Also exercise snapshot baseline when current_free_bytes is passed explicitly,
        # and category-only snapshot fallback when baseline snapshot lacks free_bytes.
        explicit_state = self.work_dir / "explicit-snap-state"
        _write_snapshot(
            explicit_state / "scans",
            stamp="20261118T030000Z",
            generated_at="2026-11-18T03:00:00Z",
            category_bytes={"docker": 10 * GiB},
            free_bytes=200 * GiB,
        )
        explicit_report = evaluate_alarm(
            state_dir=explicit_state,
            machine=self._machine(alarm_gb=60.0),
            current_free_bytes=120 * GiB,
            now=datetime(2026, 11, 19, 3, 0, tzinfo=UTC),
            notify_fn=fake_notify,
        )
        self.assertTrue(explicit_report.triggered)
        self.assertEqual(explicit_report.baseline_free_bytes, 200 * GiB)
        self.assertEqual(len(fake_notify.calls), 2)

        fallback_state = self.work_dir / "cat-fallback-state"
        _append_free_space_log(
            fallback_state / "free_space.jsonl",
            ts=datetime(2026, 11, 18, 3, 0, tzinfo=UTC),
            free_bytes=200 * GiB,
            warnings=[],
        )
        _write_snapshot(
            fallback_state / "scans",
            stamp="20261118T030000Z",
            generated_at="2026-11-18T03:00:00Z",
            category_bytes={"docker": 5 * GiB},
            free_bytes=None,
        )
        _write_snapshot(
            fallback_state / "scans",
            stamp="20261119T030000Z",
            generated_at="2026-11-19T03:00:00Z",
            category_bytes={"docker": 70 * GiB},
            free_bytes=None,
        )
        fallback_report = evaluate_alarm(
            state_dir=fallback_state,
            machine=self._machine(alarm_gb=60.0),
            current_free_bytes=120 * GiB,
            now=datetime(2026, 11, 19, 3, 0, tzinfo=UTC),
            notify_fn=fake_notify,
        )
        self.assertTrue(fallback_report.triggered)
        self.assertEqual(
            [c.category for c in fallback_report.top_categories],
            ["docker"],
        )

    def test_same_day_second_evaluation_is_suppressed_and_next_day_fires_again(self) -> None:
        log_path = self.state_dir / "free_space.jsonl"
        _append_free_space_log(
            log_path,
            ts=datetime(2026, 11, 18, 3, 0, tzinfo=UTC),
            free_bytes=200 * GiB,
            warnings=[],
        )
        fake_notify = _FakeNotify(ok=True)
        machine = self._machine(alarm_gb=60.0)

        first = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            current_free_bytes=115 * GiB,
            now=datetime(2026, 11, 19, 3, 0, tzinfo=UTC),
            notify_fn=fake_notify,
        )
        self.assertTrue(first.triggered)
        self.assertTrue(first.notified)
        self.assertEqual(len(fake_notify.calls), 1)

        second = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            current_free_bytes=110 * GiB,
            now=datetime(2026, 11, 19, 9, 0, tzinfo=UTC),
            notify_fn=fake_notify,
        )
        self.assertTrue(second.triggered)
        self.assertFalse(second.notified)
        self.assertTrue(second.suppressed)
        self.assertEqual(second.reason, "already notified on 2026-11-19")
        self.assertEqual(len(fake_notify.calls), 1)

        third = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            current_free_bytes=45 * GiB,
            now=datetime(2026, 11, 20, 3, 0, tzinfo=UTC),
            notify_fn=fake_notify,
        )
        self.assertTrue(third.triggered)
        self.assertTrue(third.notified)
        self.assertFalse(third.suppressed)
        self.assertEqual(third.alarm_date, "2026-11-20")
        self.assertEqual(len(fake_notify.calls), 2)

    def test_drop_below_or_equal_to_limit_does_not_alarm_or_notify(self) -> None:
        base_ts = datetime(2026, 11, 18, 3, 0, tzinfo=UTC)
        _append_free_space_log(
            self.state_dir / "free_space.jsonl",
            ts=base_ts,
            free_bytes=200 * GiB,
            warnings=[],
        )
        fake_notify = _FakeNotify(ok=True)
        machine = self._machine(alarm_gb=60.0)

        below = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            limit_gb=60.0,
            current_free_bytes=180 * GiB,
            now=datetime(2026, 11, 19, 3, 0, tzinfo=UTC),
            notify_fn=fake_notify,
        )
        self.assertFalse(below.triggered)
        self.assertFalse(below.notified)
        self.assertFalse(below.suppressed)
        self.assertEqual(below.free_lost_bytes, 20 * GiB)
        self.assertEqual(below.reason, "within threshold")
        self.assertEqual(len(fake_notify.calls), 0)
        self.assertFalse((self.state_dir / "alarm-state.json").exists())

        exact = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            limit_gb=60.0,
            current_free_bytes=140 * GiB,
            now=datetime(2026, 11, 19, 4, 0, tzinfo=UTC),
            notify_fn=fake_notify,
        )
        self.assertFalse(exact.triggered)
        self.assertFalse(exact.notified)
        self.assertFalse(exact.suppressed)
        self.assertEqual(exact.free_lost_bytes, 60 * GiB)
        self.assertEqual(exact.reason, "within threshold")
        self.assertEqual(len(fake_notify.calls), 0)
        self.assertFalse((self.state_dir / "alarm-state.json").exists())

    def test_no_24h_baseline_returns_reason_and_records_sample(self) -> None:
        fake_notify = _FakeNotify(ok=True)
        now_ts = datetime(2026, 11, 19, 3, 0, tzinfo=UTC)

        fresh = evaluate_alarm(
            state_dir=self.state_dir,
            machine=self._machine(),
            current_free_bytes=200 * GiB,
            now=now_ts,
            notify_fn=fake_notify,
        )
        self.assertFalse(fresh.triggered)
        self.assertFalse(fresh.notified)
        self.assertFalse(fresh.suppressed)
        self.assertIsNone(fresh.baseline_free_bytes)
        self.assertEqual(fresh.current_free_bytes, 200 * GiB)
        self.assertIsNone(fresh.free_lost_bytes)
        self.assertEqual(fresh.reason, "no 24h free-space baseline available")
        self.assertEqual(len(fake_notify.calls), 0)

        entries = _load_free_space_log(self.state_dir / "free_space.jsonl", warnings=[])
        self.assertEqual(entries, [(now_ts, 200 * GiB)])

        # Out-of-window samples (4h ago and 48h ago) are outside the 12h..36h baseline window.
        out_of_window_state = self.work_dir / "out-of-window-state"
        _append_free_space_log(
            out_of_window_state / "free_space.jsonl",
            ts=now_ts - timedelta(hours=48),
            free_bytes=250 * GiB,
            warnings=[],
        )
        _append_free_space_log(
            out_of_window_state / "free_space.jsonl",
            ts=now_ts - timedelta(hours=4),
            free_bytes=220 * GiB,
            warnings=[],
        )
        no_match = evaluate_alarm(
            state_dir=out_of_window_state,
            machine=self._machine(),
            current_free_bytes=100 * GiB,
            now=now_ts,
            notify_fn=fake_notify,
        )
        self.assertFalse(no_match.triggered)
        self.assertIsNone(no_match.baseline_free_bytes)
        self.assertEqual(no_match.reason, "no 24h free-space baseline available")
        self.assertEqual(len(fake_notify.calls), 0)

    def test_top_growing_categories_ranked_by_growth_and_capped_at_three(self) -> None:
        scans_dir = self.state_dir / "scans"
        _write_snapshot(
            scans_dir,
            stamp="20261118T030000Z",
            generated_at="2026-11-18T03:00:00Z",
            category_bytes={
                "docker": 10 * GiB,
                "models": 10 * GiB,
                "caches": 5 * GiB,
                "deps/build": 5 * GiB,
                "worktrees": 4 * GiB,
                "temp": 1 * GiB,
                "logs": 1 * GiB,
            },
            free_bytes=220 * GiB,
            items=[
                {"category": "docker", "size_bytes": 10 * GiB, "owner": "sess-a"},
                {"category": "models", "size_bytes": 10 * GiB, "owner": "sess-b"},
            ],
        )
        _write_snapshot(
            scans_dir,
            stamp="20261119T030000Z",
            generated_at="2026-11-19T03:00:00Z",
            category_bytes={
                "docker": 50 * GiB,     # +40 GiB
                "models": 35 * GiB,     # +25 GiB
                "caches": 17 * GiB,     # +12 GiB
                "deps/build": 5 * GiB,  # 0 (flat)
                "worktrees": 2 * GiB,   # -2 GiB (shrunk)
                "temp": 6 * GiB,        # +5 GiB
                "logs": 2 * GiB,        # +1 GiB
            },
            free_bytes=120 * GiB,
            items=[
                {"category": "docker", "size_bytes": 45 * GiB, "owner": "sess-a"},
                {"category": "docker", "size_bytes": 5 * GiB, "owner": "sess-z"},
                {"category": "models", "size_bytes": 35 * GiB, "owner": "sess-b"},
                {"category": "caches", "size_bytes": 17 * GiB, "owner": None},
            ],
        )
        fake_notify = _FakeNotify(ok=True)

        report = evaluate_alarm(
            state_dir=self.state_dir,
            machine=self._machine(alarm_gb=60.0),
            notify_fn=fake_notify,
        )

        self.assertTrue(report.triggered)
        self.assertEqual(len(report.top_categories), 3)
        self.assertEqual(
            [c.category for c in report.top_categories],
            ["docker", "models", "caches"],
        )
        self.assertEqual(
            [c.growth_bytes for c in report.top_categories],
            [40 * GiB, 25 * GiB, 12 * GiB],
        )
        self.assertEqual(report.top_categories[0].likely_owner, "sess-a")
        self.assertEqual(report.top_categories[1].likely_owner, "sess-b")
        self.assertIsNone(report.top_categories[2].likely_owner)
        self.assertEqual(
            fake_notify.calls[0].env["SWEEPSMITH_ALARM_TOP_CATEGORIES"],
            "docker,models,caches",
        )

    def test_format_alarm_json_and_text(self) -> None:
        triggered_report = AlarmReport(
            schema_version=1,
            alarm_date="2026-11-19",
            checked_at="2026-11-19T03:00:00Z",
            limit_gb=60.0,
            limit_bytes=60 * GiB,
            baseline_free_bytes=200 * GiB,
            current_free_bytes=115 * GiB,
            free_lost_bytes=85 * GiB,
            triggered=True,
            notified=True,
            suppressed=False,
            top_categories=(
                CategoryGrowth(
                    category="docker",
                    growth_bytes=40 * GiB,
                    start_bytes=10 * GiB,
                    end_bytes=50 * GiB,
                    likely_owner="sess-a",
                ),
            ),
            message="sweepsmith alarm (2026-11-19): free space fell by 85 GB in 24h (limit 60 GB); top growing: docker +40 GB (owner: sess-a)",
            reason="notified",
            warnings=("sample warning",),
        )
        parsed = json.loads(format_alarm_json(triggered_report))
        self.assertEqual(parsed, triggered_report.to_dict())

        text = format_alarm_text(triggered_report)
        self.assertIn("sweepsmith alarm (2026-11-19) - 2026-11-19T03:00:00Z", text)
        self.assertIn("Limit: 60 GB", text)
        self.assertIn("Warnings:", text)
        self.assertIn("  - sample warning", text)
        self.assertIn("24h free-space loss:", text)
        self.assertIn("Status: triggered=True, notified=True, suppressed=False (notified)", text)
        self.assertIn("Top growing categories:", text)
        self.assertIn("docker", text)
        self.assertIn("owner=sess-a", text)
        self.assertIn(f"Message: {triggered_report.message}", text)

        no_baseline = AlarmReport(
            schema_version=1,
            alarm_date="2026-11-19",
            checked_at="2026-11-19T03:00:00Z",
            limit_gb=45.5,
            limit_bytes=round(45.5 * GiB),
            baseline_free_bytes=None,
            current_free_bytes=200 * GiB,
            free_lost_bytes=None,
            triggered=False,
            notified=False,
            suppressed=False,
            reason="no 24h free-space baseline available",
        )
        parsed_nb = json.loads(format_alarm_json(no_baseline))
        self.assertIsNone(parsed_nb["free_lost_bytes"])

        text_nb = format_alarm_text(no_baseline)
        self.assertIn("Limit: 45.5 GB", text_nb)
        self.assertIn("Status: ok (no 24h free-space baseline available)", text_nb)

    def test_failed_notify_does_not_suppress_and_empty_notify_cmd_suppresses(self) -> None:
        base_ts = datetime(2026, 11, 18, 3, 0, tzinfo=UTC)
        _append_free_space_log(
            self.state_dir / "free_space.jsonl",
            ts=base_ts,
            free_bytes=200 * GiB,
            warnings=[],
        )

        failing_notify = _FakeNotify(ok=False, reason="exit 1")
        machine = self._machine(alarm_gb=60.0)
        failed = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            current_free_bytes=100 * GiB,
            now=datetime(2026, 11, 19, 3, 0, tzinfo=UTC),
            notify_fn=failing_notify,
        )
        self.assertTrue(failed.triggered)
        self.assertFalse(failed.notified)
        self.assertFalse(failed.suppressed)
        self.assertEqual(failed.reason, "notify failed: exit 1")
        self.assertTrue(any("notify command failed: exit 1" in w for w in failed.warnings))
        self.assertFalse((self.state_dir / "alarm-state.json").exists())

        # Retry same day with working notify_fn succeeds because state was not saved.
        ok_notify = _FakeNotify(ok=True)
        retried = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            current_free_bytes=100 * GiB,
            now=datetime(2026, 11, 19, 4, 0, tzinfo=UTC),
            notify_fn=ok_notify,
        )
        self.assertTrue(retried.triggered)
        self.assertTrue(retried.notified)
        self.assertTrue((self.state_dir / "alarm-state.json").exists())

        # Empty notify_cmd still marks alarm-state.json and suppresses repeat on same day.
        no_cmd_state = self.work_dir / "no-cmd-state"
        _append_free_space_log(
            no_cmd_state / "free_space.jsonl",
            ts=base_ts,
            free_bytes=200 * GiB,
            warnings=[],
        )
        no_cmd_machine = self._machine(alarm_gb=60.0, notify_cmd=())
        first_no_cmd = evaluate_alarm(
            state_dir=no_cmd_state,
            machine=no_cmd_machine,
            current_free_bytes=100 * GiB,
            now=datetime(2026, 11, 19, 3, 0, tzinfo=UTC),
            notify_fn=ok_notify,
        )
        self.assertTrue(first_no_cmd.triggered)
        self.assertFalse(first_no_cmd.notified)
        self.assertFalse(first_no_cmd.suppressed)
        self.assertEqual(first_no_cmd.reason, "threshold exceeded (no notify_cmd configured)")
        self.assertTrue((no_cmd_state / "alarm-state.json").exists())

        second_no_cmd = evaluate_alarm(
            state_dir=no_cmd_state,
            machine=no_cmd_machine,
            current_free_bytes=100 * GiB,
            now=datetime(2026, 11, 19, 5, 0, tzinfo=UTC),
            notify_fn=ok_notify,
        )
        self.assertTrue(second_no_cmd.suppressed)

    def test_limit_gb_override_fallback_and_df_runner_fallback(self) -> None:
        base_ts = datetime(2026, 11, 18, 3, 0, tzinfo=UTC)
        now_ts = datetime(2026, 11, 19, 3, 0, tzinfo=UTC)
        _append_free_space_log(
            self.state_dir / "free_space.jsonl",
            ts=base_ts,
            free_bytes=200 * GiB,
            warnings=[],
        )
        machine = self._machine(alarm_gb=50.0, notify_cmd=())
        fake_notify = _FakeNotify(ok=True)

        # limit_gb=0 falls back to machine.alarm_gb (50.0)
        fallback_zero = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            limit_gb=0,
            current_free_bytes=160 * GiB,
            now=now_ts,
            notify_fn=fake_notify,
        )
        self.assertEqual(fallback_zero.limit_gb, 50.0)
        self.assertFalse(fallback_zero.triggered)

        # Positive limit_gb overrides machine.alarm_gb
        override = evaluate_alarm(
            state_dir=self.state_dir,
            machine=machine,
            limit_gb=30.0,
            current_free_bytes=160 * GiB,
            now=now_ts,
            notify_fn=fake_notify,
        )
        self.assertEqual(override.limit_gb, 30.0)
        self.assertTrue(override.triggered)

        # current_free_bytes=None without snapshot free_bytes calls runner (`df -kP`)
        df_ok_state = self.work_dir / "df-ok-state"
        _append_free_space_log(
            df_ok_state / "free_space.jsonl",
            ts=base_ts,
            free_bytes=200 * GiB,
            warnings=[],
        )
        avail_kb = (100 * GiB) // 1024
        ok_runner = _FakeRunner(
            RunResult(
                argv=("df", "-kP", str(df_ok_state)),
                returncode=0,
                stdout=(
                    "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                    f"/dev/fake 209715200 104857600 {avail_kb} 50% /\n"
                ),
                stderr="",
                ok=True,
                unsure=False,
            )
        )
        df_ok_report = evaluate_alarm(
            state_dir=df_ok_state,
            machine=self._machine(alarm_gb=60.0),
            runner=ok_runner,
            now=now_ts,
            notify_fn=fake_notify,
        )
        self.assertTrue(df_ok_report.triggered)
        self.assertTrue(df_ok_report.notified)
        self.assertEqual(df_ok_report.current_free_bytes, 100 * GiB)
        self.assertEqual(ok_runner.calls[0][:2], ("df", "-kP"))

        # Failing df runner appends warning and avoids triggering
        df_fail_state = self.work_dir / "df-fail-state"
        _append_free_space_log(
            df_fail_state / "free_space.jsonl",
            ts=base_ts,
            free_bytes=200 * GiB,
            warnings=[],
        )
        fail_runner = _FakeRunner(
            RunResult(
                argv=("df", "-kP", str(df_fail_state)),
                returncode=1,
                stdout="",
                stderr="df boom",
                ok=False,
                unsure=True,
                reason="df exited with status 1",
            )
        )
        df_fail_report = evaluate_alarm(
            state_dir=df_fail_state,
            machine=self._machine(alarm_gb=60.0),
            runner=fail_runner,
            now=now_ts,
            notify_fn=fake_notify,
        )
        self.assertFalse(df_fail_report.triggered)
        self.assertIsNone(df_fail_report.current_free_bytes)
        self.assertEqual(df_fail_report.reason, "no 24h free-space baseline available")
        self.assertIn("df exited with status 1", df_fail_report.warnings)


class TestAlarmHelpers(helpers.SandboxTestCase):
    """Direct unit tests for baseline selection, logs, state, df parser, and category growth."""

    def test_select_24h_baseline_entry_window_and_tiebreak(self) -> None:
        ref = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)

        too_recent = (ref - timedelta(hours=11, minutes=59), "too-recent")
        min_edge = (ref - timedelta(hours=12), "min-edge")
        max_edge = (ref - timedelta(hours=36), "max-edge")
        too_old = (ref - timedelta(hours=36, minutes=1), "too-old")

        self.assertIsNone(_select_24h_baseline_entry([too_recent, too_old], reference_ts=ref))
        self.assertEqual(_select_24h_baseline_entry([min_edge], reference_ts=ref), min_edge)
        self.assertEqual(_select_24h_baseline_entry([max_edge], reference_ts=ref), max_edge)

        ideal = (ref - timedelta(hours=23, minutes=30), "ideal")
        chosen = _select_24h_baseline_entry(
            [too_recent, min_edge, ideal, max_edge, too_old],
            reference_ts=ref,
        )
        self.assertEqual(chosen, ideal)

        # Equidistant from 24h (20h ago vs 28h ago -> both 4h from target): prefers newer timestamp.
        older_eq = (ref - timedelta(hours=28), "older")
        newer_eq = (ref - timedelta(hours=20), "newer")
        self.assertEqual(
            _select_24h_baseline_entry([older_eq, newer_eq], reference_ts=ref),
            newer_eq,
        )

    def test_free_space_log_load_append_and_malformed_lines(self) -> None:
        log_path = self.state_dir / "nested" / "free_space.jsonl"
        warnings: list[str] = []
        self.assertEqual(_load_free_space_log(log_path, warnings=warnings), [])

        ts_late = datetime(2026, 11, 19, 5, 0, tzinfo=UTC)
        ts_early = datetime(2026, 11, 18, 5, 0, tzinfo=UTC)
        _append_free_space_log(log_path, ts=ts_late, free_bytes=120 * GiB, warnings=warnings)
        _append_free_space_log(log_path, ts=ts_early, free_bytes=200 * GiB, warnings=warnings)

        # Append noise lines that should be ignored gracefully.
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write("\n")
            fh.write("{not-json\n")
            fh.write('["not-a-dict"]\n')
            fh.write('{"ts": "bad-ts", "free_bytes": 10}\n')
            fh.write('{"ts": "2026-11-18T06:00:00Z", "free_bytes": -5}\n')
            fh.write('{"ts": "2026-11-18T06:00:00Z", "free_bytes": true}\n')

        entries = _load_free_space_log(log_path, warnings=warnings)
        self.assertEqual(entries, [(ts_early, 200 * GiB), (ts_late, 120 * GiB)])
        self.assertEqual(warnings, [])

        # Directory path triggers OSError warnings on read and append without raising.
        dir_log = self.work_dir / "log-as-dir"
        dir_log.mkdir()
        io_warnings: list[str] = []
        self.assertEqual(_load_free_space_log(dir_log, warnings=io_warnings), [])
        _append_free_space_log(dir_log, ts=ts_late, free_bytes=10 * GiB, warnings=io_warnings)
        self.assertEqual(len(io_warnings), 2)
        self.assertIn("failed to read free space log", io_warnings[0])
        self.assertIn("failed to record free space sample", io_warnings[1])

    def test_alarm_state_read_write_and_error_handling(self) -> None:
        state_file = self.state_dir / "sub" / "alarm-state.json"
        warnings: list[str] = []
        self.assertEqual(_read_alarm_state(state_file, warnings=warnings), {})

        payload = {"last_alarm_date": "2026-11-19", "free_lost_bytes": 75 * GiB}
        _write_alarm_state(state_file, payload, warnings=warnings)
        self.assertEqual(_read_alarm_state(state_file, warnings=warnings), payload)
        self.assertEqual(warnings, [])

        # Non-dict JSON returns empty dict without crashing.
        state_file.write_text("[1, 2, 3]\n", encoding="utf-8")
        self.assertEqual(_read_alarm_state(state_file, warnings=warnings), {})

        # Malformed JSON records a warning and returns empty dict.
        state_file.write_text("{corrupt", encoding="utf-8")
        self.assertEqual(_read_alarm_state(state_file, warnings=warnings), {})
        self.assertEqual(len(warnings), 1)
        self.assertIn("failed to read alarm state", warnings[0])

        # Directory path triggers OSError warning when writing alarm state.
        dir_state = self.work_dir / "state-as-dir"
        dir_state.mkdir()
        write_warnings: list[str] = []
        _write_alarm_state(dir_state, payload, warnings=write_warnings)
        self.assertEqual(len(write_warnings), 1)
        self.assertIn("failed to write alarm state", write_warnings[0])

    def test_measure_df_free_bytes_with_fake_runner(self) -> None:
        target = self.work_dir

        ok_runner = _FakeRunner(
            RunResult(
                argv=("df", "-kP", str(target)),
                returncode=0,
                stdout="Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 1000 200 512 20% /\n",
                stderr="",
                ok=True,
                unsure=False,
            )
        )
        self.assertEqual(measure_df_free_bytes(ok_runner, target), (512 * 1024, None))

        cases = [
            (
                RunResult(argv=("df",), returncode=1, stdout="", stderr="", ok=False, unsure=True, reason=""),
                "df failed",
            ),
            (
                RunResult(argv=("df",), returncode=0, stdout="header only\n", stderr="", ok=True, unsure=False),
                "unexpected df output",
            ),
            (
                RunResult(argv=("df",), returncode=0, stdout="hdr\n/dev/x 100 200\n", stderr="", ok=True, unsure=False),
                "cannot parse df available column",
            ),
            (
                RunResult(argv=("df",), returncode=0, stdout="hdr\n/dev/x 100 200 nope 10% /\n", stderr="", ok=True, unsure=False),
                "invalid df available blocks: 'nope'",
            ),
            (
                RunResult(argv=("df",), returncode=0, stdout="hdr\n/dev/x 100 200 -4 10% /\n", stderr="", ok=True, unsure=False),
                "negative df available blocks: -4",
            ),
        ]
        for canned, expected_err in cases:
            val, err = measure_df_free_bytes(_FakeRunner(canned), target)
            self.assertIsNone(val)
            self.assertEqual(err, expected_err)

    def test_compute_top_growing_categories_and_likely_owner_edge_cases(self) -> None:
        self.assertEqual(_compute_top_growing_categories(None, None), ())

        ts1 = datetime(2026, 11, 18, 3, 0, tzinfo=UTC)
        ts2 = datetime(2026, 11, 19, 3, 0, tzinfo=UTC)
        baseline = SnapshotRecord(
            path=Path("a.json"),
            timestamp=ts1,
            date=ts1.date(),
            categories={
                "docker": 10,
                "models": 10,
                "caches": None,
                "deps/build": 5,
                "worktrees": 5,
                "temp": 0,
                "logs": 0,
                "trash": None,
                "other": 0,
            },
            total_bytes=30,
            free_bytes=100,
            owner_bytes_by_category={"docker": {"alice": 10, "bob": 5}},
        )
        latest = SnapshotRecord(
            path=Path("b.json"),
            timestamp=ts2,
            date=ts2.date(),
            categories={
                "docker": 20,      # +10 (owners shrank or flat -> fallback picks largest end_bytes)
                "models": 20,      # +10 (tie with docker; HISTORY_CATEGORIES order puts docker first)
                "caches": 50,      # baseline is None -> skipped
                "deps/build": 15,  # +10
                "worktrees": 15,   # +10 (4th tied category -> dropped by limit=3)
                "temp": 2,
                "logs": 0,
                "trash": None,
                "other": 0,
            },
            total_bytes=122,
            free_bytes=50,
            owner_bytes_by_category={
                "docker": {"alice": 8, "bob": 5},
                "models": {},
            },
        )

        top = _compute_top_growing_categories(latest, baseline, limit=3)
        self.assertEqual(len(top), 3)
        self.assertEqual(
            [c.category for c in top],
            [c for c in HISTORY_CATEGORIES if c in {"docker", "models", "deps/build"}],
        )
        self.assertEqual(_likely_owner_for_category("docker", latest=latest, baseline=baseline), "alice")
        self.assertIsNone(_likely_owner_for_category("models", latest=latest, baseline=baseline))


class TestAlarmCommand(helpers.SandboxTestCase):
    """In-process tests for `sweepsmith.commands.alarm`."""

    def test_register_and_run_alarm_text_json_and_invalid_now(self) -> None:
        parser = argparse.ArgumentParser()
        alarm_cmd.register(parser)

        # Text mode without baseline (no df, no notify_cmd).
        args_text = parser.parse_args(
            [
                "--state-dir",
                str(self.state_dir),
                "--home",
                str(self.home),
                "--free-bytes",
                str(100 * GiB),
                "--now",
                "2026-11-19T03:00:00Z",
                "--limit-gb",
                "42",
            ]
        )
        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            rc = alarm_cmd.run_alarm(args_text)
        self.assertEqual(rc, 0)
        self.assertIn("Limit: 42 GB", stdout_buf.getvalue())
        self.assertIn("no 24h free-space baseline available", stdout_buf.getvalue())

        # JSON mode 24h later triggers alarm; no machine.toml so no notify_cmd runs.
        args_json = parser.parse_args(
            [
                "--state-dir",
                str(self.state_dir),
                "--home",
                str(self.home),
                "--free-bytes",
                str(20 * GiB),
                "--now",
                "2026-11-20T03:00:00Z",
                "--limit-gb",
                "42",
                "--json",
            ]
        )
        json_buf = io.StringIO()
        with contextlib.redirect_stdout(json_buf):
            rc_json = alarm_cmd.run_alarm(args_json)
        self.assertEqual(rc_json, 0)
        payload = json.loads(json_buf.getvalue())
        self.assertTrue(payload["triggered"])
        self.assertEqual(payload["limit_gb"], 42.0)
        self.assertEqual(payload["free_lost_bytes"], 80 * GiB)

        # Invalid --now exits with code 2 and writes error to stderr.
        args_bad = parser.parse_args(
            [
                "--state-dir",
                str(self.state_dir),
                "--home",
                str(self.home),
                "--now",
                "not-a-timestamp",
            ]
        )
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            rc_bad = alarm_cmd.run_alarm(args_bad)
        self.assertEqual(rc_bad, 2)
        self.assertIn("invalid --now timestamp", stderr_buf.getvalue())

    def test_resolve_home_and_state_dir_env_overrides(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "SWEEPSMITH_HOME": str(self.home),
                "SWEEPSMITH_STATE_DIR": str(self.state_dir),
            },
            clear=False,
        ):
            resolved_home = alarm_cmd._resolve_home(None)
            self.assertEqual(resolved_home, self.home)
            self.assertEqual(alarm_cmd._resolve_state_dir(None, resolved_home), self.state_dir)

        with mock.patch.dict(os.environ, {}, clear=True):
            custom_home = self.work_dir / "custom-home"
            self.assertEqual(
                alarm_cmd._resolve_state_dir(None, custom_home),
                custom_home / ".local" / "state" / "sweepsmith",
            )


if __name__ == "__main__":
    unittest.main()
