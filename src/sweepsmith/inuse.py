"""Single-pass cached in-use detection via open files (`lsof`) and process cwd/command (`ps`, `lsof`)."""

from __future__ import annotations

import argparse
import os
import re
import tempfile
import threading
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from sweepsmith.config import (
    DEFAULT_LSOF_TIMEOUT_SECONDS,
    MAX_LSOF_TIMEOUT_SECONDS,
    MIN_LSOF_TIMEOUT_SECONDS,
    MachineConfig,
)
from sweepsmith.run import DEFAULT_TIMEOUT_SECONDS, Runner, RunResult

PS_INUSE_ARGV = ("ps", "-ww", "-ax", "-o", "pid=,command=")
LSOF_CWD_ARGV = ("lsof", "-a", "-d", "cwd", "-Fpn")

_BROAD_CONTAINERS = frozenset(
    {
        "/",
        "/Users",
        "/home",
        "/tmp",
        "/var",
        "/var/tmp",
        "/var/folders",
        "/opt",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/Applications",
        "/Volumes",
        "/cores",
        "/dev",
        "/etc",
    }
)
_MACOS_VAR_FOLDERS_RE = re.compile(r"^/var/folders/[^/]+/[^/]+(?:/[TC0])?$")


@dataclass(frozen=True)
class InUseStatus:
    """Result of checking whether a path is currently open or used by a running process."""

    in_use: bool
    unsure: bool
    reason: str = ""


def normalize_open_path(raw: Path | str) -> str:
    """Normalize path slashes and macOS /private/ prefix consistently with lsof output."""
    text = os.fspath(raw)
    if not text:
        return ""
    norm = os.path.normpath(text)
    if norm == "/private":
        return "/"
    if norm.startswith("/private/"):
        return norm[len("/private") :]
    return norm


def under_open(target: Path | str, open_paths: Iterable[str]) -> bool:
    """Return True if any open path equals target or lies directly beneath target/."""
    norm_target = normalize_open_path(target)
    if not norm_target:
        return False
    prefix = "/" if norm_target == "/" else norm_target + "/"
    for open_path in open_paths:
        norm_open = normalize_open_path(open_path)
        if not norm_open:
            continue
        if norm_open == norm_target or norm_open.startswith(prefix):
            return True
    return False


def _extract_command_paths(command: str) -> list[str]:
    """Extract normalized absolute paths from a process command line (never reads env)."""
    paths: list[str] = []
    for raw_tok in command.split():
        tok = raw_tok.strip("\"'")
        candidates: list[str] = []
        if tok.startswith("/") and not tok.startswith("//"):
            candidates.append(tok)
        elif "=" in tok:
            rhs = tok.split("=", 1)[1].strip("\"'")
            if rhs.startswith("/") and not rhs.startswith("//"):
                candidates.append(rhs)
        for cand in candidates:
            norm = normalize_open_path(cand)
            if norm and norm != "/":
                paths.append(norm)
    return paths


def _parse_ps_commands(stdout: str, *, skip_pid: int) -> list[tuple[int, list[str]]]:
    rows: list[tuple[int, list[str]]] = []
    for line in stdout.splitlines():
        parts = line.strip().split(None, 1)
        if not parts or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        if pid == skip_pid:
            continue
        cmd = parts[1] if len(parts) > 1 else ""
        cmd_paths = _extract_command_paths(cmd)
        if cmd_paths:
            rows.append((pid, cmd_paths))
    return rows


def _parse_lsof_cwds(stdout: str, *, skip_pid: int) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    seen_pids: set[int] = set()
    pid: int | None = None
    for line in stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n/") and pid is not None and pid != skip_pid and pid not in seen_pids:
            norm = normalize_open_path(line[1:])
            if norm:
                seen_pids.add(pid)
                rows.append((pid, norm))
    return rows


class InUseChecker:
    """Runs one cached pass (`lsof` open files, `ps` commands, `lsof` cwds) per scan."""

    def __init__(
        self,
        runner: Runner,
        *,
        home: Path | None = None,
        roots: Iterable[Path] = (),
        self_pid: int | None = None,
        lsof_timeout: float | None = None,
    ) -> None:
        self._runner = runner
        self._lsof_timeout = lsof_timeout
        # Set when lsof reached its time limit; scan_all adds it to the report warnings.
        self.timeout_warning: str = ""
        self._self_pid = os.getpid() if self_pid is None else self_pid
        self._extra_broad: set[str] = {
            normalize_open_path(tempfile.gettempdir()),
            normalize_open_path(home if home is not None else Path.home()),
        }
        runner_env = getattr(runner, "env", None)
        if isinstance(runner_env, dict):
            for env_key in ("HOME", "SWEEPSMITH_HOME", "TMPDIR"):
                val = runner_env.get(env_key, "")
                if val.startswith("/"):
                    self._extra_broad.add(normalize_open_path(val))
        for root in roots:
            norm_root = normalize_open_path(root)
            if norm_root:
                self._extra_broad.add(norm_root)

        self._loaded = False
        self._load_lock = threading.Lock()
        self._unsure_reason: str = ""
        self._open_set: set[str] = set()
        self._open_sorted: list[str] = []
        self._proc_uses: list[tuple[str, int, str, bool]] = []

    def _is_broad_container(self, norm_path: str) -> bool:
        if norm_path in _BROAD_CONTAINERS or norm_path in self._extra_broad:
            return True
        return bool(_MACOS_VAR_FOLDERS_RE.match(norm_path))

    def preload(self) -> None:
        """Take the open-files snapshot now (so callers can overlap it with other work)."""
        self._ensure_loaded()

    def _ensure_loaded(self) -> None:
        # Providers run concurrently: the first caller loads, the others wait
        # (the flag is set before loading, so an unlocked reader would see empty sets).
        with self._load_lock:
            if self._loaded:
                return
            self._loaded = True
            self._load()

    def _lsof_failure(self, res: RunResult, fallback: str) -> str:
        """Reason for a failed lsof call; a reached time limit also sets timeout_warning."""
        if not res.timed_out:
            return res.reason or fallback
        limit = self._lsof_timeout
        if limit is None:
            limit = getattr(self._runner, "timeout", DEFAULT_TIMEOUT_SECONDS)
        self.timeout_warning = (
            f"lsof did not answer in {limit:g} s, so open files are unknown and every item "
            "that needs this check is kept; allow more time with --lsof-timeout or "
            "lsof_timeout_seconds in machine.toml"
        )
        return f"lsof did not answer in {limit:g} s (timed out)"

    def _load(self) -> None:

        res = self._runner.run(["lsof", "-nP", "-F", "n"], timeout=self._lsof_timeout)
        if not res.ok:
            self._unsure_reason = self._lsof_failure(res, "lsof failed")
            return

        ps_res = self._runner.run(PS_INUSE_ARGV)
        if not ps_res.ok:
            self._unsure_reason = ps_res.reason or "ps failed"
            return

        cwd_res = self._runner.run(LSOF_CWD_ARGV, timeout=self._lsof_timeout)
        if not cwd_res.ok:
            self._unsure_reason = self._lsof_failure(cwd_res, "lsof cwd failed")
            return

        paths: set[str] = set()
        cur_pid: int | None = None
        for line in res.stdout.splitlines():
            if line.startswith("p") and line[1:].isdigit():
                cur_pid = int(line[1:])
                continue
            if cur_pid == self._self_pid:
                continue
            if not line.startswith("n") or len(line) <= 1:
                continue
            raw_path = line[1:]
            if not raw_path.startswith("/"):
                continue
            norm = normalize_open_path(raw_path)
            if norm:
                paths.add(norm)
        self._open_set = paths
        self._open_sorted = sorted(paths)

        seen_uses: set[tuple[str, str]] = set()
        uses: list[tuple[str, int, str, bool]] = []
        for pid, cwd_path in sorted(_parse_lsof_cwds(cwd_res.stdout, skip_pid=self._self_pid)):
            key = (cwd_path, "cwd")
            if key not in seen_uses:
                seen_uses.add(key)
                uses.append((cwd_path, pid, "cwd", not self._is_broad_container(cwd_path)))

        for pid, cmd_paths in sorted(_parse_ps_commands(ps_res.stdout, skip_pid=self._self_pid)):
            for cmd_path in cmd_paths:
                key = (cmd_path, "command line")
                if key not in seen_uses:
                    seen_uses.add(key)
                    uses.append(
                        (cmd_path, pid, "command line", not self._is_broad_container(cmd_path))
                    )
        self._proc_uses = uses

    def check(self, target: Path | str) -> InUseStatus:
        """Check whether target, an ancestor, or a descendant is open or used by a process."""
        self._ensure_loaded()
        if self._unsure_reason:
            return InUseStatus(in_use=False, unsure=True, reason=self._unsure_reason)

        norm_target = normalize_open_path(target)
        if not norm_target:
            return InUseStatus(in_use=False, unsure=False)

        prefix = "/" if norm_target == "/" else norm_target + "/"
        for proc_path, pid, source, allow_descendants in self._proc_uses:
            if proc_path == norm_target or proc_path.startswith(prefix):
                return InUseStatus(
                    in_use=True,
                    unsure=False,
                    reason=f"used by running process {pid} ({source})",
                )
            if allow_descendants and norm_target.startswith(proc_path + "/"):
                return InUseStatus(
                    in_use=True,
                    unsure=False,
                    reason=f"used by running process {pid} ({source})",
                )

        if norm_target in self._open_set:
            return InUseStatus(in_use=True, unsure=False, reason="open handle on path")

        idx = bisect_left(self._open_sorted, prefix)
        if idx < len(self._open_sorted) and self._open_sorted[idx].startswith(prefix):
            return InUseStatus(in_use=True, unsure=False, reason="open handle under path")

        return InUseStatus(in_use=False, unsure=False)

    def check_cwd(self, target: Path | str) -> InUseStatus:
        """Check whether any running process has cwd equal to or beneath target."""
        self._ensure_loaded()
        if self._unsure_reason:
            return InUseStatus(in_use=False, unsure=True, reason=self._unsure_reason)

        norm_target = normalize_open_path(target)
        if not norm_target:
            return InUseStatus(in_use=False, unsure=False)

        prefix = "/" if norm_target == "/" else norm_target + "/"
        for proc_path, pid, source, _ in self._proc_uses:
            if source == "cwd" and (
                proc_path == norm_target or proc_path.startswith(prefix)
            ):
                return InUseStatus(
                    in_use=True,
                    unsure=False,
                    reason=f"worktree in use by running process {pid} (cwd)",
                )
        return InUseStatus(in_use=False, unsure=False)


def _lsof_timeout_seconds(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid number: {raw!r}") from exc
    if not MIN_LSOF_TIMEOUT_SECONDS <= value <= MAX_LSOF_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"must be from {MIN_LSOF_TIMEOUT_SECONDS:g} to {MAX_LSOF_TIMEOUT_SECONDS:g} "
            f"seconds, got {raw!r}"
        )
    return value


def add_lsof_timeout_argument(parser: argparse.ArgumentParser) -> None:
    """Register ``--lsof-timeout`` on a subcommand parser."""
    parser.add_argument(
        "--lsof-timeout",
        type=_lsof_timeout_seconds,
        default=None,
        metavar="SECONDS",
        help=(
            f"Time limit for each lsof call of the in-use check, {MIN_LSOF_TIMEOUT_SECONDS:g} "
            f"to {MAX_LSOF_TIMEOUT_SECONDS:g} (default: lsof_timeout_seconds in machine.toml, "
            f"else {DEFAULT_LSOF_TIMEOUT_SECONDS:g}). Items are kept when lsof does not answer."
        ),
    )


def lsof_timeout_from_args(args: argparse.Namespace, machine: MachineConfig) -> float:
    """Return the limit given on the command line, else the machine setting."""
    chosen = getattr(args, "lsof_timeout", None)
    return machine.lsof_timeout_seconds if chosen is None else chosen


__all__ = [
    "LSOF_CWD_ARGV",
    "PS_INUSE_ARGV",
    "InUseChecker",
    "InUseStatus",
    "add_lsof_timeout_argument",
    "lsof_timeout_from_args",
    "normalize_open_path",
    "under_open",
]
