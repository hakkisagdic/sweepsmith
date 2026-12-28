"""Process table parsing, ownership records and report details (no process is touched here).

Everything in this module is pure: it parses text that read-only commands printed
(`ps`, `lsof`, `launchctl list`) and reads the tool's own job records. Process
environments are never read, and command lines are redacted before they are stored.

Job record contract (read by `load_job_records`): a folder of `*.json` files, each an
object with optional fields `id`, `state` (running, finished, ...), `pid`, `cwd` (or
`worktree`), `session` and `label`. Folders come from `SWEEPSMITH_JOB_DIRS`
(os.pathsep separated) and `<state_dir>/jobs`.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# One fixed column set for every `ps` call, so parsing has a single shape.
PS_FORMAT = "pid=,ppid=,uid=,lstart=,etime=,time=,%cpu=,rss=,stat=,tty=,command="
_PS_FIELDS = 14  # tokens before the command column (lstart is five tokens)

NO_TTY = frozenset({"", "?", "??", "-"})
MAX_COMMAND_CHARS = 4096
SHORT_COMMAND_CHARS = 100

# Job state words. Anything else is "unknown", which never leads to a candidate.
RUNNING_STATES = frozenset(
    {"running", "active", "started", "starting", "in_progress", "in-progress", "queued", "pending"}
)
FINISHED_STATES = frozenset(
    {
        "finished", "done", "complete", "completed", "success", "succeeded", "failed",
        "error", "stopped", "exited", "cancelled", "canceled", "aborted", "killed", "timeout",
    }
)

# Folders whose children are worktrees: `<anything>/wt/<name>` and friends.
WORKTREE_PARENTS: tuple[tuple[str, ...], ...] = (
    ("wt",),
    (".claude", "worktrees"),
    (".worktrees",),
)

_TEMP_PATTERNS = (
    re.compile(r"^/tmp(/|$)"),
    re.compile(r"^/var/tmp(/|$)"),
    re.compile(r"^/var/folders/[^/]+/[^/]+/T(/|$)"),
)


@dataclass(frozen=True)
class ProcInfo:
    """One row of the process table."""

    pid: int
    ppid: int
    uid: int
    lstart: str
    elapsed_s: float
    cputime_s: float
    cpu_pct: float
    rss_kb: int
    stat: str
    tty: str
    command: str

    @property
    def has_tty(self) -> bool:
        return self.tty not in NO_TTY

    @property
    def lifetime_cpu_pct(self) -> float:
        """CPU use over the whole life: cputime / elapsed."""
        if self.elapsed_s <= 0:
            return 0.0
        return 100.0 * self.cputime_s / self.elapsed_s


def parse_etime(text: str) -> float:
    """Parse ps `etime` ([[dd-]hh:]mm:ss) to seconds."""
    raw = text.strip()
    days = 0
    if "-" in raw:
        day_part, raw = raw.split("-", 1)
        days = int(day_part)
    parts = [float(p) for p in raw.split(":")]
    secs = 0.0
    for part in parts:
        secs = secs * 60.0 + part
    return days * 86400.0 + secs


def parse_cputime(text: str) -> float:
    """Parse ps `time` ([dd-][hh:]mm:ss.cc) to seconds."""
    return parse_etime(text)


def parse_ps(text: str) -> list[ProcInfo]:
    """Parse output of `ps` with PS_FORMAT. Malformed rows are skipped."""
    rows: list[ProcInfo] = []
    for line in text.splitlines():
        parts = line.split(None, _PS_FIELDS)
        if len(parts) < _PS_FIELDS:
            continue
        try:
            rows.append(
                ProcInfo(
                    pid=int(parts[0]),
                    ppid=int(parts[1]),
                    uid=int(parts[2]),
                    lstart=" ".join(parts[3:8]),
                    elapsed_s=parse_etime(parts[8]),
                    cputime_s=parse_cputime(parts[9]),
                    cpu_pct=float(parts[10]),
                    rss_kb=int(parts[11]),
                    stat=parts[12],
                    tty=parts[13],
                    command=redact_command(parts[14]) if len(parts) > _PS_FIELDS else "",
                )
            )
        except ValueError:
            continue
    return rows


# --- command redaction -------------------------------------------------------------

_SECRET_WORDS = (
    "token|secret|passw(?:or)?d|passwd|pwd|api[-_]?key|apikey|auth|credential|"
    "private[-_]?key|access[-_]?key|bearer"
)
_SECRET_ASSIGN = re.compile(
    rf"^(-{{0,2}}[A-Za-z0-9_.-]*(?:{_SECRET_WORDS})[A-Za-z0-9_.-]*)=.+$", re.IGNORECASE
)
_SECRET_FLAG = re.compile(
    rf"^-{{1,2}}[A-Za-z0-9_.-]*(?:{_SECRET_WORDS})[A-Za-z0-9_.-]*$", re.IGNORECASE
)
_SECRET_SHAPE = re.compile(
    r"^(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|xox[abpr]-[A-Za-z0-9-]{8,}"
    r"|AKIA[A-Z0-9]{12,}|[A-Za-z0-9_-]{32,})$"
)


def redact_command(command: str) -> str:
    """Collapse whitespace and hide anything that looks like a secret in a command line."""
    tokens = command.split()
    out: list[str] = []
    hide_next = False
    for tok in tokens:
        if hide_next:
            out.append("<redacted>")
            hide_next = False
            continue
        assign = _SECRET_ASSIGN.match(tok)
        if assign:
            out.append(f"{assign.group(1)}=<redacted>")
        elif _SECRET_FLAG.match(tok) or tok.lower() == "bearer":
            out.append(tok)
            hide_next = True
        elif _SECRET_SHAPE.match(tok):
            out.append("<redacted>")
        else:
            out.append(tok)
    return " ".join(out)[:MAX_COMMAND_CHARS]


def shorten_command(command: str, limit: int = SHORT_COMMAND_CHARS) -> str:
    """Shorten an already redacted command line for display."""
    if len(command) <= limit:
        return command
    return command[: limit - 3] + "..."


# --- lsof / launchctl parsing ------------------------------------------------------


def parse_lsof_cwd(text: str) -> dict[int, str]:
    """Parse `lsof -a -p LIST -d cwd -Fpn` output to {pid: cwd}."""
    result: dict[int, str] = {}
    pid: int | None = None
    for line in text.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n") and pid is not None and line.startswith("n/"):
            result.setdefault(pid, line[1:])
    return result


def parse_lsof_listen(text: str) -> dict[int, list[int]]:
    """Parse `lsof -iTCP -sTCP:LISTEN -nP -Fpn` output to {pid: sorted ports}."""
    ports: dict[int, set[int]] = {}
    pid: int | None = None
    for line in text.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n") and pid is not None and ":" in line:
            tail = line.rsplit(":", 1)[1].split(" ", 1)[0]
            if tail.isdigit():
                ports.setdefault(pid, set()).add(int(tail))
    return {p: sorted(v) for p, v in ports.items()}


def parse_launchctl_list(text: str) -> list[tuple[int | None, str]]:
    """Parse `launchctl list` rows (PID, status, label) to [(pid or None, label)]."""
    rows: list[tuple[int | None, str]] = []
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < 3 or cols[0].strip() == "PID":
            continue
        pid_text = cols[0].strip()
        pid = int(pid_text) if pid_text.isdigit() else None
        label = cols[2].strip()
        if label:
            rows.append((pid, label))
    return rows


# --- paths -------------------------------------------------------------------------


def strip_private(path: str) -> str:
    """Drop the macOS /private prefix so /var and /private/var compare equal."""
    norm = os.path.normpath(path)
    if norm.startswith("/private/"):
        return norm[len("/private"):]
    return norm


def real_norm(path: str) -> str:
    """Resolved, normalized path (for comparison only)."""
    try:
        return strip_private(os.path.realpath(path))
    except OSError:
        return strip_private(path)


def temp_roots() -> tuple[str, ...]:
    """Extra temp roots of this process (its TMPDIR)."""
    return (real_norm(tempfile.gettempdir()),)


def is_temp_path(path: str | None, extra_roots: Iterable[str] = ()) -> bool:
    """True if path lies in a temporary folder (/tmp, /var/folders/*/*/T, TMPDIR)."""
    if not path or not path.startswith("/"):
        return False
    for cand in (strip_private(path), real_norm(path)):
        if any(pat.match(cand) for pat in _TEMP_PATTERNS):
            return True
        for root in (*temp_roots(), *extra_roots):
            if cand == root or cand.startswith(root.rstrip("/") + "/"):
                return True
    return False


def is_under(path: str, root: str) -> bool:
    """True if path equals root or lies beneath it (lexical, /private-insensitive)."""
    a, b = strip_private(path), strip_private(root)
    return a == b or a.startswith(b.rstrip("/") + "/")


def worktree_root_of(
    path: str | None, parents: Iterable[tuple[str, ...]] = WORKTREE_PARENTS
) -> str | None:
    """Return the innermost worktree folder that contains path, judged by folder layout only."""
    if not path or not path.startswith("/"):
        return None
    parts = Path(os.path.normpath(path)).parts
    best: int | None = None
    for parent in parents:
        width = len(parent)
        for idx in range(1, len(parts) - width):
            if parts[idx : idx + width] == parent and (best is None or idx + width > best):
                best = idx + width
    return None if best is None else str(Path(*parts[: best + 1]))


def ancestor_pids(pid: int, table: Mapping[int, ProcInfo]) -> list[int]:
    """Parent chain of pid (excluding pid itself and pid 0/1)."""
    chain: list[int] = []
    seen = {pid}
    cur = table.get(pid)
    while cur is not None and cur.ppid > 1 and cur.ppid not in seen:
        chain.append(cur.ppid)
        seen.add(cur.ppid)
        cur = table.get(cur.ppid)
    return chain


# --- job records -------------------------------------------------------------------


@dataclass(frozen=True)
class JobRecord:
    """One job record of the factory, reduced to what ownership proof needs."""

    id: str
    state: str  # running | finished | unknown
    pid: int | None = None
    cwd: str | None = None
    session: str | None = None
    label: str | None = None


def _state_of(raw: Any) -> str:
    word = str(raw or "").strip().lower()
    if word in RUNNING_STATES:
        return "running"
    if word in FINISHED_STATES:
        return "finished"
    return "unknown"


def load_job_records(dirs: Iterable[Path]) -> tuple[list[JobRecord], list[str]]:
    """Read `*.json` job records. Returns (records, problems); a problem makes results unsure."""
    records: list[JobRecord] = []
    problems: list[str] = []
    for folder in dirs:
        try:
            names = sorted(p for p in folder.iterdir() if p.suffix == ".json")
        except FileNotFoundError:
            continue
        except OSError as exc:
            problems.append(f"job records {folder.name}: {exc.strerror or exc}")
            continue
        for path in names[:2000]:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                problems.append(f"job record {path.name} unreadable")
                continue
            if not isinstance(data, dict):
                problems.append(f"job record {path.name} is not an object")
                continue
            pid = data.get("pid")
            cwd = (
                data.get("cwd")
                or data.get("worktree")
                or data.get("workdir")
                or data.get("project_path")
            )
            session = data.get("session") or data.get("session_id")
            raw_state = data.get("state") or data.get("status")
            if (
                raw_state is None
                and isinstance(data.get("exit_code"), int)
                and not isinstance(data.get("exit_code"), bool)
            ):
                state = "finished"
            else:
                state = _state_of(raw_state)
            records.append(
                JobRecord(
                    id=str(data.get("id") or data.get("job_id") or path.stem),
                    state=state,
                    pid=pid if isinstance(pid, int) and not isinstance(pid, bool) else None,
                    cwd=cwd if isinstance(cwd, str) and cwd.startswith("/") else None,
                    session=str(session) if session else None,
                    label=str(data["label"]) if data.get("label") else None,
                )
            )
    return records, problems


def command_tokens(command: str) -> set[str]:
    """Whitespace and `=` separated tokens of a command line (for session id matching)."""
    return set(re.split(r"[\s=]+", command))


# --- report details ----------------------------------------------------------------

KIND_ORPHAN = "orphan"
KIND_RUNAWAY = "runaway"
KIND_DEV_SERVER = "dev-server"
PROCESS_KINDS = frozenset({KIND_ORPHAN, KIND_RUNAWAY, KIND_DEV_SERVER})

FLAG_ORPHAN = "orphan"
FLAG_RUNAWAY = "runaway"
FLAG_IDLE_DEV = "idle-dev-server"
FLAG_OWNED_RUNNING = "owned-running"
FLAG_UNKNOWN_OWNER = "unknown-owner"
FLAG_RECENT = "recent"


@dataclass(frozen=True)
class ProcDetail:
    """Everything the report says about one process (stored in the scan JSON)."""

    pid: int
    ppid: int
    start: str
    elapsed_s: float
    cpu_pct: float
    cpu_now_pct: float | None
    rss_kb: int
    tty: str
    command: str
    command_short: str
    cwd: str | None
    ports: tuple[int, ...]
    kind: str
    owner: str | None
    owner_state: str
    flags: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "start": self.start,
            "elapsed_s": round(self.elapsed_s, 1),
            "cpu_pct": round(self.cpu_pct, 1),
            "cpu_now_pct": None if self.cpu_now_pct is None else round(self.cpu_now_pct, 1),
            "rss_kb": self.rss_kb,
            "tty": self.tty,
            "command": self.command,
            "command_short": self.command_short,
            "cwd": self.cwd,
            "ports": list(self.ports),
            "kind": self.kind,
            "owner": self.owner,
            "owner_state": self.owner_state,
            "flags": list(self.flags),
        }

