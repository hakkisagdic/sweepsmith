"""`sweepsmith stop-process`: stop exact pids that are candidates in the latest report.

This is the only place in the tool that signals a process. It takes explicit pids (never names or
patterns, and no option to stop all), accepts only pids that appear as candidates of kind
orphan/runaway/dev-server in the latest report, re-reads each pid's start time and command line
right before acting, refuses on any difference (pid reuse), sends SIGTERM to that exact pid, waits,
and never escalates unless that pid was also named with `--force-kill`. Every attempt writes one
JSONL ledger line to `<state-dir>/ledger.jsonl`.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from sweepsmith.commands.scan import _resolve_home, _resolve_state_dir
from sweepsmith.procstate import (
    PROCESS_KINDS,
    PS_FORMAT,
    ProcInfo,
    ancestor_pids,
    parse_ps,
    shorten_command,
)
from sweepsmith.run import Runner

COMMAND_NAME = "stop-process"
COMMAND_HELP = "Stop exact pids that are candidates in the latest report (SIGTERM; never by name)."
DEFAULT_GRACE_SECONDS = 10.0
KILL_GRACE_SECONDS = 5.0
POLL_SECONDS = 0.1
LEDGER_NAME = "ledger.jsonl"


@dataclass(frozen=True)
class Outcome:
    """Result for one requested pid."""

    pid: int
    ok: bool
    text: str


def latest_report_path(state_dir: Path) -> Path | None:
    """Newest saved scan report (`scans/scan-*.json`) under the state folder."""
    scans = state_dir / "scans"
    try:
        names = sorted(
            p for p in scans.iterdir() if p.name.startswith("scan-") and p.suffix == ".json"
        )
    except OSError:
        return None
    return names[-1] if names else None


def load_process_items(report_path: Path) -> dict[int, dict[str, Any]]:
    """Process items of a saved report, keyed by pid. Raises ValueError for an unusable report."""
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"report {report_path.name} cannot be read: {exc}") from exc
    items = data.get("items") if isinstance(data, dict) else None
    if items is None or not isinstance(items, list):
        raise ValueError(f"report {report_path.name} has no items")
    found: dict[int, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict) or item.get("provider") != "processes":
            continue
        detail = item.get("process")
        if (
            isinstance(detail, dict)
            and isinstance(detail.get("pid"), int)
            and not isinstance(detail.get("pid"), bool)
        ):
            found[detail["pid"]] = item
    return found


def _read_pid(runner: Runner, pid: int) -> tuple[ProcInfo | None, str | None]:
    """Read one pid via Runner. Returns (info_or_none, error_or_none)."""
    res = runner.run(["ps", "-ww", "-p", str(pid), "-o", PS_FORMAT])
    if res.returncode is None:
        return None, res.reason or "ps failed"
    rows = parse_ps(res.stdout) if res.stdout else []
    found = next((r for r in rows if r.pid == pid), None)
    if found is not None:
        return found, None
    if not res.ok and res.returncode != 1:
        return None, res.reason or "ps failed"
    return None, None


def _gone(current: ProcInfo | None, start: str) -> bool:
    """Gone means: not listed, a zombie, or the pid now belongs to another process."""
    return current is None or current.stat.startswith("Z") or current.lstart != start


def _wait_gone(
    runner: Runner, pid: int, start: str, seconds: float, sleep: Callable[[float], None]
) -> bool:
    waited = 0.0
    while True:
        current, err = _read_pid(runner, pid)
        if err is None and _gone(current, start):
            return True
        if waited >= seconds:
            return False
        sleep(POLL_SECONDS)
        waited += POLL_SECONDS


def _differences(detail: Mapping[str, Any], current: ProcInfo) -> list[str]:
    diffs: list[str] = []
    if detail.get("start") != current.lstart:
        diffs.append(
            f"start time changed: report '{detail.get('start')}', now '{current.lstart}'"
        )
    if detail.get("command") != current.command:
        diffs.append(
            "command line changed: report "
            f"'{shorten_command(str(detail.get('command')))}', now '{shorten_command(current.command)}'"
        )
    return diffs


def _append_ledger(
    path: Path, pid: int, item: Mapping[str, Any] | None, outcome: str, when: datetime
) -> None:
    detail_raw = (item or {}).get("process")
    detail = detail_raw if isinstance(detail_raw, Mapping) else {}
    line = {
        "when": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": "stop-process",
        "object": f"pid {pid}",
        "pid": pid,
        "command": detail.get("command"),
        "start": detail.get("start"),
        "owner": (item or {}).get("owner"),
        "reason": (item or {}).get("reason"),
        "size": (detail.get("rss_kb") or 0) * 1024,
        "rule": "processes",
        "class": (item or {}).get("cls"),
        "undo": "none (a stopped process cannot be restored)",
        "outcome": outcome,
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(line, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def stop_processes(
    pids: Sequence[int],
    *,
    items: Mapping[int, Mapping[str, Any]],
    runner: Runner,
    ledger_path: Path,
    grace_seconds: float = DEFAULT_GRACE_SECONDS,
    force_kill: Sequence[int] = (),
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> list[Outcome]:
    """Stop each pid in order. One Outcome and one ledger line per pid."""
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.open("a", encoding="utf-8").close()  # fail before any signal if unwritable
    table_res = runner.run(["ps", "-ww", "-ax", "-o", PS_FORMAT])
    table = {p.pid: p for p in parse_ps(table_res.stdout)} if table_res.ok else None

    outcomes: list[Outcome] = []
    for pid in dict.fromkeys(pids):
        item = items.get(pid)
        outcome = _stop_one(
            pid, item, table, runner, grace_seconds, pid in force_kill, sleep
        )
        _append_ledger(ledger_path, pid, item, outcome.text, now())
        outcomes.append(outcome)
    return outcomes


def _stop_one(
    pid: int,
    item: Mapping[str, Any] | None,
    table: Mapping[int, ProcInfo] | None,
    runner: Runner,
    grace_seconds: float,
    force: bool,
    sleep: Callable[[float], None],
) -> Outcome:
    def refuse(text: str) -> Outcome:
        return Outcome(pid, False, f"refused: {text}")

    if pid <= 1:
        return refuse(f"invalid pid {pid}")
    if item is None:
        return refuse(f"pid {pid} is not in the latest report")
    if item.get("kind") not in PROCESS_KINDS:
        return refuse(
            f"item kind {item.get('kind')!r} is not a stoppable process kind {sorted(PROCESS_KINDS)}"
        )
    detail = item.get("process")
    if not isinstance(detail, Mapping):
        return refuse(f"pid {pid} has no process details in the report")
    if item.get("verdict") != "candidate":
        return refuse(
            f"report says {item.get('verdict_label')}; only candidates can be stopped"
        )
    if table is None:
        return refuse("the process table cannot be read")
    me = os.getpid()
    if pid == me or pid == os.getppid() or pid in ancestor_pids(me, table):
        return refuse("pid belongs to this tool or its parents")

    current, err = _read_pid(runner, pid)
    if err is not None:
        return refuse(f"cannot re-check pid {pid}: {err}")
    if current is None:
        return Outcome(pid, True, "already gone")
    diffs = _differences(detail, current)
    if diffs:
        return refuse("; ".join(diffs) + " (pid reused?)")

    start = str(detail["start"])
    sent = _signal(pid, signal.SIGTERM)
    if sent is not None:
        return Outcome(pid, sent.startswith("gone"), sent)
    if _wait_gone(runner, pid, start, grace_seconds, sleep):
        return Outcome(pid, True, "stopped (SIGTERM)")
    if not force:
        return Outcome(
            pid,
            False,
            f"still running after {grace_seconds:g}s; not escalated (--force-kill {pid} sends SIGKILL)",
        )

    again, err_again = _read_pid(runner, pid)
    if err_again is not None:
        return refuse(f"cannot re-check pid {pid} before SIGKILL: {err_again}")
    if again is None or _differences(detail, again):
        return Outcome(pid, True, "gone before SIGKILL")
    sent = _signal(pid, signal.SIGKILL)
    if sent is not None:
        return Outcome(pid, sent.startswith("gone"), sent)
    if _wait_gone(runner, pid, start, KILL_GRACE_SECONDS, sleep):
        return Outcome(pid, True, "stopped (SIGKILL, explicit --force-kill)")
    return Outcome(pid, False, "still running after SIGKILL")


def _signal(pid: int, sig: signal.Signals) -> str | None:
    """Send sig to exactly one positive pid > 1. Never signals process groups."""
    if pid <= 1:
        return f"refused: invalid pid {pid}"
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        return "gone before the signal"
    except PermissionError:
        return f"refused: no permission to signal pid {pid}"
    return None


def run_stop_process(
    args: argparse.Namespace,
    *,
    runner: Runner | None = None,
    sleep: Callable[[float], None] = time.sleep,
    out: TextIO | None = None,
) -> int:
    """Execute the stop-process subcommand. Exit 0 only when every pid was handled."""
    stream = out or sys.stdout
    forced = list(args.force_kill or [])
    extra = [p for p in forced if p not in args.pid]
    if extra:
        stream.write(f"--force-kill must also be given as --pid: {extra}\n")
        return 2

    home = _resolve_home(args.home)
    state_dir = _resolve_state_dir(args.state_dir, home)
    report = Path(args.report) if args.report else latest_report_path(state_dir)
    if report is None:
        stream.write("no saved report: run `sweepsmith scan --save` first\n")
        return 1
    try:
        items = load_process_items(report)
    except ValueError as exc:
        stream.write(f"{exc}\n")
        return 1

    outcomes = stop_processes(
        args.pid,
        items=items,
        runner=runner or Runner(),
        ledger_path=Path(args.ledger) if args.ledger else state_dir / LEDGER_NAME,
        grace_seconds=args.grace,
        force_kill=forced,
        sleep=sleep,
    )
    for result in outcomes:
        stream.write(f"pid {result.pid}: {result.text}\n")
    return 0 if all(o.ok for o in outcomes) else 1


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith stop-process`."""
    parser.add_argument(
        "--pid",
        type=int,
        action="append",
        required=True,
        metavar="N",
        help="Pid to stop (repeatable). It must be a candidate in the latest report.",
    )
    parser.add_argument(
        "--force-kill",
        type=int,
        action="append",
        metavar="N",
        help="Also send SIGKILL to this pid if SIGTERM did not stop it (repeat per pid).",
    )
    parser.add_argument("--report", metavar="FILE", help="Saved scan report (default: newest).")
    parser.add_argument("--grace", type=float, default=DEFAULT_GRACE_SECONDS, metavar="SECONDS")
    parser.add_argument("--state-dir", metavar="DIR", help="Override the state directory.")
    parser.add_argument("--home", metavar="DIR", help="Override the home directory.")
    parser.add_argument(
        "--ledger", metavar="FILE", help="Ledger file (default: <state-dir>/ledger.jsonl)."
    )
    parser.set_defaults(func=run_stop_process)


__all__ = [
    "COMMAND_HELP",
    "COMMAND_NAME",
    "Outcome",
    "latest_report_path",
    "load_process_items",
    "register",
    "run_stop_process",
    "stop_processes",
]
