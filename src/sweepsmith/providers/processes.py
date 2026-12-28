"""Read-only processes provider: orphans, runaways and idle dev servers, each with ownership proof.

The provider only reads (`ps`, `lsof`, `launchctl list`, `git worktree list`, the tool's own
job records). A finding becomes a candidate only when its owner is proven to be finished or
gone; with no owner proof it is reported as `unknown owner`. Stopping a process is a separate
explicit command (`sweepsmith stop-process`), never done here.
"""

from __future__ import annotations

import os
import plistlib
import shutil
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from xml.parsers.expat import ExpatError
from typing import Any

from sweepsmith.model import (
    ActionKind,
    ActionSpec,
    Cls,
    Item,
    ScanContext,
    Verdict,
    make_item_id,
)
from sweepsmith.procstate import (
    FLAG_IDLE_DEV,
    FLAG_ORPHAN,
    FLAG_OWNED_RUNNING,
    FLAG_RECENT,
    FLAG_RUNAWAY,
    FLAG_UNKNOWN_OWNER,
    KIND_DEV_SERVER,
    KIND_ORPHAN,
    KIND_RUNAWAY,
    PS_FORMAT,
    WORKTREE_PARENTS,
    JobRecord,
    ProcDetail,
    ProcInfo,
    ancestor_pids,
    command_tokens,
    is_temp_path,
    is_under,
    load_job_records,
    parse_launchctl_list,
    parse_lsof_cwd,
    parse_lsof_listen,
    parse_ps,
    real_norm,
    redact_command,
    shorten_command,
    worktree_root_of,
)

PS_ARGV = ("ps", "-ww", "-A", "-o", PS_FORMAT)
LSOF_LISTEN_ARGV = ("lsof", "-iTCP", "-sTCP:LISTEN", "-nP", "-Fpn")
JOB_DIRS_ENV = "SWEEPSMITH_JOB_DIRS"
SESSION_ENV = "SWEEPSMITH_SESSION"
CONFIRM_TEXT = "cannot be undone; confirm required"
LSOF_CHUNK = 100
QUERY_TIMEOUT_SECONDS = 30.0

_SEVERITY = (KIND_ORPHAN, KIND_RUNAWAY, KIND_DEV_SERVER)


@dataclass(frozen=True)
class Owner:
    """Ownership proof. state: running | finished | removed | exists | unsure | unknown."""

    name: str | None
    state: str
    note: str = ""


@dataclass
class _Facts:
    """Everything read once per scan."""

    jobs: list[JobRecord]
    launch: list[tuple[int | None, str]]
    programs: list[tuple[str, str]]
    sessions: tuple[str, ...]
    unsure: list[str] = field(default_factory=list)
    worktrees: dict[str, tuple[str, str]] = field(default_factory=dict)


class ProcessesProvider:
    """Finds orphan, runaway and idle dev-server processes; never touches a process."""

    def __init__(
        self,
        *,
        cpu_threshold: float = 80.0,
        runaway_seconds: float = 600.0,
        idle_dev_server_seconds: float = 6 * 3600.0,
        idle_cpu_pct: float = 2.0,
        recent_seconds: float = 600.0,
        sample_seconds: float = 3.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        worktree_parents: Sequence[tuple[str, ...]] = WORKTREE_PARENTS,
    ) -> None:
        self.cpu_threshold = cpu_threshold
        self.runaway_seconds = runaway_seconds
        self.idle_dev_server_seconds = idle_dev_server_seconds
        self.idle_cpu_pct = idle_cpu_pct
        self.recent_seconds = recent_seconds
        self.sample_seconds = sample_seconds
        self._sleep = sleep
        self._clock = clock
        self._worktree_parents = tuple(worktree_parents)

    # --- scan ---------------------------------------------------------------------

    def scan(self, ctx: ScanContext) -> Iterator[Item]:
        res = ctx.runner.run(PS_ARGV, timeout=QUERY_TIMEOUT_SECONDS)
        if not res.ok:
            yield _unsure_item(res.reason or "ps failed")
            return
        t_first = self._clock()
        table = {p.pid: p for p in parse_ps(res.stdout)}
        skip = self._own_pids(table)
        own_tty = table[os.getpid()].tty if os.getpid() in table else ""
        mine = [
            p
            for p in table.values()
            if p.uid == os.getuid()
            and p.pid not in skip
            and not (p.has_tty and p.tty == own_tty)
        ]

        ports, ports_ok = self._listeners(ctx)
        runaway_pre = {
            p.pid
            for p in mine
            if ports_ok
            and not p.has_tty
            and p.pid not in ports
            and p.elapsed_s >= self.runaway_seconds
            and p.lifetime_cpu_pct >= self.cpu_threshold
        }
        dev_pre = {
            p.pid
            for p in mine
            if ports_ok
            and p.pid in ports
            and p.elapsed_s >= self.idle_dev_server_seconds
            and p.lifetime_cpu_pct < self.idle_cpu_pct
        }
        sampled = self._sample(ctx, table, runaway_pre | dev_pre, t_first)

        need_cwd = {p.pid for p in mine if p.ppid == 1} | runaway_pre | dev_pre
        cwds = self._cwds(ctx, need_cwd)

        facts = self._read_facts(ctx)
        by_pid = {p.pid: p for p in mine}
        for pid in sorted(need_cwd):
            p = by_pid.get(pid)
            if p is None:
                continue
            cwd = cwds.get(pid)
            now_pct = sampled.get(pid)
            kinds: list[str] = []
            why: dict[str, str] = {}
            orphan_why = self._orphan_reason(ctx, facts, p, cwd)
            if orphan_why:
                kinds.append(KIND_ORPHAN)
                why[KIND_ORPHAN] = orphan_why
            if pid in runaway_pre and now_pct is not None and now_pct >= self.cpu_threshold:
                kinds.append(KIND_RUNAWAY)
                why[KIND_RUNAWAY] = (
                    f"runaway: cpu {now_pct:.0f}% now, {p.lifetime_cpu_pct:.0f}% over "
                    f"{p.elapsed_s / 60:.0f} min, no terminal, no port"
                )
            if (
                pid in dev_pre
                and now_pct is not None
                and now_pct < self.idle_cpu_pct
                and cwd is not None
                and os.path.isdir(cwd)
            ):
                kinds.append(KIND_DEV_SERVER)
                ports_text = ",".join(str(x) for x in ports.get(pid, []))
                why[KIND_DEV_SERVER] = (
                    f"dev server, idle {p.elapsed_s / 3600:.1f} h, port {ports_text}"
                )
            if not kinds:
                continue
            yield self._item(ctx, facts, table, p, cwd, ports.get(pid, []), now_pct, kinds, why)

    # --- reading ------------------------------------------------------------------

    @staticmethod
    def _own_pids(table: Mapping[int, ProcInfo]) -> set[int]:
        me = os.getpid()
        return {me, os.getppid(), *ancestor_pids(me, table)}

    @staticmethod
    def _is_temp(ctx: ScanContext, path: str | None) -> bool:
        if not path:
            return False
        if is_under(path, os.fspath(ctx.home)):
            return False
        return is_temp_path(path)

    def _listeners(self, ctx: ScanContext) -> tuple[dict[int, list[int]], bool]:
        res = ctx.runner.run(LSOF_LISTEN_ARGV, timeout=QUERY_TIMEOUT_SECONDS)
        ports = parse_lsof_listen(res.stdout)
        if not res.ok and not res.stdout:
            ctx.warnings.append(
                f"processes: listening ports unknown ({res.reason}); runaway and dev-server checks skipped"
            )
            return {}, False
        return ports, True

    def _sample(
        self, ctx: ScanContext, table: Mapping[int, ProcInfo], pids: set[int], t_first: float
    ) -> dict[int, float]:
        """Second CPU sample a few seconds later: {pid: cpu% over the interval}."""
        if not pids:
            return {}
        self._sleep(self.sample_seconds)
        res = ctx.runner.run(PS_ARGV, timeout=QUERY_TIMEOUT_SECONDS)
        span = self._clock() - t_first
        if not res.ok or span <= 0:
            return {}
        later = {p.pid: p for p in parse_ps(res.stdout)}
        out: dict[int, float] = {}
        for pid in pids:
            a, b = table.get(pid), later.get(pid)
            if a is None or b is None or a.lstart != b.lstart:
                continue
            out[pid] = 100.0 * max(0.0, b.cputime_s - a.cputime_s) / span
        return out

    def _cwds(self, ctx: ScanContext, pids: set[int]) -> dict[int, str]:
        found: dict[int, str] = {}
        ordered = sorted(pids)
        for start in range(0, len(ordered), LSOF_CHUNK):
            chunk = ordered[start : start + LSOF_CHUNK]
            res = ctx.runner.run(
                ["lsof", "-a", "-p", ",".join(str(x) for x in chunk), "-d", "cwd", "-Fpn"],
                timeout=QUERY_TIMEOUT_SECONDS,
            )
            found.update(parse_lsof_cwd(res.stdout))
            if not res.ok and not res.stdout and res.returncode != 1:
                ctx.warnings.append(
                    f"processes: working directories unknown ({res.reason}); orphan check incomplete"
                )
        return found

    def _read_facts(self, ctx: ScanContext) -> _Facts:
        dirs = [Path(d) for d in ctx.env.get(JOB_DIRS_ENV, "").split(os.pathsep) if d]
        dirs.append(ctx.state_dir / "jobs")
        jobs, problems = load_job_records(dirs)
        launch: list[tuple[int | None, str]] = []
        programs: list[tuple[str, str]] = []
        runner_env = getattr(ctx.runner, "env", None)
        if runner_env is not None and "PATH" in runner_env:
            search_path: str | None = runner_env["PATH"]
        elif "PATH" in ctx.env:
            search_path = ctx.env["PATH"]
        else:
            search_path = None
        if search_path != "" and shutil.which("launchctl", path=search_path) is not None:
            res = ctx.runner.run(["launchctl", "list"], timeout=QUERY_TIMEOUT_SECONDS)
            if res.ok:
                launch = parse_launchctl_list(res.stdout)
                programs = _launch_agent_programs(
                    ctx.home / "Library" / "LaunchAgents", ctx.home, ctx.warnings
                )
            else:
                problems.append(f"launchctl list failed ({res.reason})")
        sessions = list(getattr(ctx.machine, "sessions", ()) or ())
        env_session = ctx.env.get(SESSION_ENV, "").strip()
        if env_session and env_session not in sessions:
            sessions.append(env_session)
        return _Facts(
            jobs=jobs,
            launch=launch,
            programs=programs,
            sessions=tuple(sessions),
            unsure=problems,
        )

    # --- judging ------------------------------------------------------------------

    def _orphan_reason(
        self, ctx: ScanContext, facts: _Facts, p: ProcInfo, cwd: str | None
    ) -> str:
        if p.ppid != 1:
            return ""
        root = worktree_root_of(cwd, self._worktree_parents)
        if root is not None:
            state, note = self._worktree_state(ctx, facts, root)
            if state == "removed":
                return f"orphan: worktree {os.path.basename(root)} {note}"
        if cwd is not None and self._is_temp(ctx, cwd):
            return "orphan: started from a temporary folder"
        argv_paths = [t for t in p.command.split()[:3] if t.startswith("/")]
        if any(self._is_temp(ctx, t) for t in argv_paths):
            return "orphan: program started from a temporary folder"
        return ""

    def _worktree_state(
        self, ctx: ScanContext, facts: _Facts, root: str
    ) -> tuple[str, str]:
        """(exists | removed | unsure, note) for a worktree folder."""
        cached = facts.worktrees.get(root)
        if cached is not None:
            return cached
        result = self._probe_worktree(ctx, root)
        facts.worktrees[root] = result
        return result

    @staticmethod
    def _probe_worktree(ctx: ScanContext, root: str) -> tuple[str, str]:
        if not os.path.exists(root):
            return "removed", "no longer exists"
        res = ctx.runner.run(["git", "-C", root, "worktree", "list", "--porcelain"])
        if res.ok:
            listed = {
                real_norm(line[len("worktree ") :])
                for line in res.stdout.splitlines()
                if line.startswith("worktree ")
            }
            if real_norm(root) in listed:
                return "exists", ""
            return "removed", "is not in git worktree list"
        if res.returncode is None:
            return "unsure", res.reason
        link = Path(root) / ".git"
        try:
            text = link.read_text(encoding="utf-8") if link.is_file() else ""
        except OSError:
            text = ""
        if text.startswith("gitdir:") and not os.path.exists(text[len("gitdir:") :].strip()):
            return "removed", "lost its git bookkeeping"
        return "exists", ""

    def _owner(
        self,
        ctx: ScanContext,
        facts: _Facts,
        table: Mapping[int, ProcInfo],
        p: ProcInfo,
        cwd: str | None,
    ) -> Owner:
        chain = {p.pid, *ancestor_pids(p.pid, table)}
        tokens = command_tokens(p.command)
        matches = [
            r
            for r in facts.jobs
            if (r.pid is not None and r.pid in chain)
            or (r.cwd and cwd and is_under(cwd, r.cwd))
            or (r.session and r.session in tokens)
        ]
        running = [r for r in matches if r.state == "running"]
        if running:
            return Owner(f"job {running[0].id}", "running")
        if matches:
            first = next((r for r in matches if r.state == "unknown"), matches[0])
            state = "unsure" if first.state == "unknown" else "finished"
            note = "job record state unknown" if state == "unsure" else ""
            return Owner(f"job {first.id}", state, note)

        active_labels = {label for launch_pid, label in facts.launch if launch_pid is not None}
        for launch_pid, label in facts.launch:
            if launch_pid is not None and launch_pid in chain:
                return Owner(f"launchd {label}", "running")
        for label, program in facts.programs:
            if p.command == program or p.command.startswith(program + " "):
                if label in active_labels:
                    return Owner(f"launchd {label}", "running")
                return Owner(f"launchd {label}", "finished", "label is not running this process")

        for session in facts.sessions:
            if session in tokens:
                return Owner(f"session {session}", "exists")

        root = worktree_root_of(cwd, self._worktree_parents)
        if root is not None:
            state, note = self._worktree_state(ctx, facts, root)
            return Owner(f"worktree {os.path.basename(root)}", state, note)
        if cwd is not None and not self._is_temp(ctx, cwd):
            for scan_root in ctx.roots:
                if is_under(cwd, os.fspath(scan_root)) and os.path.isdir(cwd):
                    return Owner(f"project {scan_root.name}", "exists")
        return Owner(None, "unknown")

    def _item(
        self,
        ctx: ScanContext,
        facts: _Facts,
        table: Mapping[int, ProcInfo],
        p: ProcInfo,
        cwd: str | None,
        ports: list[int],
        now_pct: float | None,
        kinds: list[str],
        why: Mapping[str, str],
    ) -> ProcessItem:
        kind = next(k for k in _SEVERITY if k in kinds)
        owner = self._owner(ctx, facts, table, p, cwd)
        flags = [
            {KIND_ORPHAN: FLAG_ORPHAN, KIND_RUNAWAY: FLAG_RUNAWAY, KIND_DEV_SERVER: FLAG_IDLE_DEV}[k]
            for k in _SEVERITY
            if k in kinds
        ]
        recent = p.elapsed_s < self.recent_seconds
        if recent:
            flags.append(FLAG_RECENT)
        redacted = redact_command(p.command)
        short = shorten_command(redacted)
        lead = "; ".join(why[k] for k in _SEVERITY if k in kinds)
        if short:
            lead = f"{lead} [{short}]"

        verdict = Verdict.KEEP
        if owner.state == "running":
            flags.append(FLAG_OWNED_RUNNING)
            clause = f"owned by running {owner.name}"
        elif recent:
            clause = f"recent ({p.elapsed_s:.0f}s < {self.recent_seconds:.0f}s), never a candidate"
        elif owner.state == "unknown":
            flags.append(FLAG_UNKNOWN_OWNER)
            clause = "unknown owner, report only"
        elif owner.state == "unsure" or facts.unsure:
            clause = f"unsure: {owner.note or facts.unsure[0]}"
        elif owner.state == "exists":
            clause = f"owner {owner.name} still exists, no finished job record"
        else:
            verdict = Verdict.CANDIDATE
            done = "finished" if owner.state == "finished" else owner.note or "gone"
            clause = f"owner {owner.name} {done}; stop (SIGTERM), confirm required"
        reason = f"{clause}; {lead}"

        detail = ProcDetail(
            pid=p.pid,
            ppid=p.ppid,
            start=p.lstart,
            elapsed_s=p.elapsed_s,
            cpu_pct=p.lifetime_cpu_pct,
            cpu_now_pct=now_pct,
            rss_kb=p.rss_kb,
            tty=p.tty,
            command=redacted,
            command_short=short,
            cwd=cwd,
            ports=tuple(ports),
            kind=kind,
            owner=owner.name,
            owner_state=owner.state,
            flags=tuple(flags),
        )
        path = f"//process/{p.pid}"
        action = (
            ActionSpec(ActionKind.COMMAND, ("sweepsmith", "stop-process", "--pid", str(p.pid)))
            if verdict is Verdict.CANDIDATE
            else ActionSpec(ActionKind.REPORT)
        )
        return ProcessItem(
            id=make_item_id("processes", kind, f"{p.pid}:{p.lstart}"),
            provider="processes",
            kind=kind,
            path=path,
            size_bytes=max(0, p.rss_kb) * 1024,
            age_days=max(0.0, p.elapsed_s) / 86400.0,
            owner=owner.name,
            cls=Cls.UNKNOWN,
            verdict=verdict,
            reason=reason,
            action=action,
            undo=CONFIRM_TEXT,
            category="other",
            detail=detail,
        )


@dataclass(frozen=True)
class ProcessItem(Item):
    """An Item that also carries the process details the stop command re-checks."""

    detail: ProcDetail | None = field(default=None, kw_only=True)

    def to_dict(self, category: str | None = None) -> dict[str, Any]:
        data = super().to_dict(category)
        if self.detail is not None:
            data["process"] = self.detail.to_dict()
        return data


def _unsure_item(reason: str) -> Item:
    text = reason if reason.startswith("unsure: ") else f"unsure: {reason}"
    return Item(
        id=make_item_id("processes", KIND_ORPHAN, "scan"),
        provider="processes",
        kind=KIND_ORPHAN,
        path="//process/scan",
        size_bytes=0,
        age_days=0.0,
        owner=None,
        cls=Cls.UNKNOWN,
        verdict=Verdict.KEEP,
        reason=text,
        action=ActionSpec(ActionKind.REPORT),
        undo="",
        category="other",
    )


def _launch_agent_programs(
    folder: Path,
    home: Path | None = None,
    warnings: list[str] | None = None,
) -> list[tuple[str, str]]:
    """(label, redacted program line) of every launch agent plist. Only two keys are read.

    A plist that cannot be parsed is skipped; one warning names it relative to home (no content).
    """
    out: list[tuple[str, str]] = []
    try:
        names = sorted(p for p in folder.iterdir() if p.suffix == ".plist")
    except OSError:
        return out
    for path in names[:500]:
        try:
            with path.open("rb") as handle:
                data = plistlib.load(handle)
        except (OSError, ValueError, ExpatError, plistlib.InvalidFileException):
            _warn_skipped_plist(path, home, warnings)
            continue
        if not isinstance(data, dict):
            _warn_skipped_plist(path, home, warnings)
            continue
        label = data.get("Label")
        args = data.get("ProgramArguments")
        if isinstance(label, str) and isinstance(args, list) and args:
            program = redact_command(" ".join(str(a) for a in args))
            if program:
                out.append((label, program))
    return out


def _warn_skipped_plist(path: Path, home: Path | None, warnings: list[str] | None) -> None:
    if warnings is None:
        return
    try:
        shown = str(path.relative_to(home)) if home is not None else path.name
    except ValueError:
        shown = path.name
    warnings.append(f"skipped unreadable plist: {shown}")


def get_provider() -> ProcessesProvider:
    """Factory used by provider discovery."""
    return ProcessesProvider()


__all__ = ["CONFIRM_TEXT", "Owner", "ProcessItem", "ProcessesProvider", "get_provider"]
