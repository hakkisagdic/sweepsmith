"""Single-pass cached in-use detection via open files (`lsof`) and process cwd/command (`ps`, `lsof`)."""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
import threading
import unicodedata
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

PS_INUSE_ARGV = ("ps", "-ww", "-A", "-o", "pid=,command=")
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
# Case-folding turns a dotted capital I into a plain "i" and a combining dot: one letter here.
_NON_ASCII_RE = re.compile("(?:i\u0307|[^\x00-\x7f])+")
# `lsof` and `ps` print these in a form of their own (control characters, a backslash, bytes
# that are not UTF-8), or they end a line of the output; such a name never matches.
_REWRITTEN_CHARS_RE = re.compile("[\x00-\x1f\x7f-\x9f\\\\\u2028\u2029\ud800-\udfff]")
_LSOF_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2})+")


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


def _fold(text: str) -> str:
    """One spelling per name on macOS, whose default volumes ignore case and Unicode form."""
    if sys.platform != "darwin":
        return text
    return unicodedata.normalize("NFC", text.casefold())


def _lsof_names(raw: str) -> tuple[str, ...]:
    """The name as printed, plus its decoded form.

    Without a UTF-8 locale (a launchd job, for example) `lsof` prints every non-ASCII byte
    as ``\\xNN``; the raw text would never match the folder it belongs to.
    """
    if "\\x" not in raw:
        return (raw,)
    decoded = _LSOF_ESCAPE_RE.sub(
        lambda m: bytes.fromhex(m.group(0).replace("\\x", "")).decode("utf-8", "replace"), raw
    )
    return (raw, decoded)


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


def _extract_relative_paths(command: str, cwd: str) -> list[str]:
    """Paths below ``cwd`` that a command line names relative to it (``job.py runs/a``)."""
    if not cwd or cwd == "/":
        return []
    paths: list[str] = []
    for raw_tok in command.split():
        tok = raw_tok.strip("\"'")
        if "=" in tok:
            tok = tok.split("=", 1)[1].strip("\"'")
        if not tok or tok.startswith(("-", "/", "~")) or "://" in tok:
            continue
        norm = normalize_open_path(cwd + "/" + tok)
        if norm.startswith(cwd + "/"):
            paths.append(norm)
    return paths


def _names_path(command: str, path: str) -> bool:
    """True when the command line holds this very path, quoted, with spaces or before a ``;``."""
    pos = command.find(path)
    while pos != -1:
        following = command[pos + len(path) : pos + len(path) + 1]
        if not (following.isalnum() or following in ("_", "-", ".", "+", "@", "~", "%")):
            return True
        pos = command.find(path, pos + 1)
    return False


def _loose_pattern(path: str) -> re.Pattern[str] | None:
    """The path with every non-ASCII run open, or None for a plain ASCII path.

    Without a UTF-8 locale `ps` prints such letters as ``?`` or as an escape.
    """
    if path.isascii():
        return None
    parts = _NON_ASCII_RE.split(path)
    runs = _NON_ASCII_RE.findall(path)
    text = re.escape(parts[0])
    for run, part in zip(runs, parts[1:], strict=True):
        text += f".{{1,{len(run.encode('utf-8', 'surrogatepass')) * 8}}}?" + re.escape(part)
    return re.compile(text)


def _ps_commands(stdout: str, *, skip_pid: int) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    for line in stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit() and int(parts[0]) != skip_pid:
            rows.append((int(parts[0]), parts[1]))
    return rows


def _parse_lsof_cwds(stdout: str, *, skip_pid: int) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    seen_pids: set[int] = set()
    pid: int | None = None
    for line in stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n/") and pid is not None and pid != skip_pid and pid not in seen_pids:
            for name in _lsof_names(line[1:]):
                norm = normalize_open_path(name)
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
        self._home = home
        self._roots = tuple(roots)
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
        for root in self._roots:
            norm_root = normalize_open_path(root)
            if norm_root:
                self._extra_broad.add(norm_root)

        self._loaded = False
        self._load_lock = threading.Lock()
        self._unsure_reason: str = ""
        self._open_set: set[str] = set()
        self._open_sorted: list[str] = []
        # (path, pid, source, protects what lies below it), in reporting order.
        self._proc_uses: list[tuple[str, int, str, bool]] = []
        self._use_paths: list[tuple[str, int]] = []
        self._uses_at: dict[str, list[int]] = {}
        self._commands: list[tuple[int, str]] = []

    def refreshed(self) -> InUseChecker:
        """A checker with the same settings that takes a new snapshot."""
        return InUseChecker(
            self._runner,
            home=self._home,
            roots=self._roots,
            self_pid=self._self_pid,
            lsof_timeout=self._lsof_timeout,
        )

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
            if not line.startswith("n/"):
                continue
            for name in _lsof_names(line[1:]):
                norm = normalize_open_path(name)
                if norm:
                    paths.add(_fold(norm))
        self._open_set = paths
        self._open_sorted = sorted(paths)

        seen_uses: set[tuple[str, str]] = set()
        uses: list[tuple[str, int, str, bool]] = []

        def add_use(path: str, pid: int, source: str, *, protects_below: bool) -> None:
            if (path, source) not in seen_uses:
                seen_uses.add((path, source))
                uses.append((path, pid, source, protects_below))

        cwd_rows = sorted(_parse_lsof_cwds(cwd_res.stdout, skip_pid=self._self_pid))
        for pid, cwd_path in cwd_rows:
            add_use(cwd_path, pid, "cwd", protects_below=not self._is_broad_container(cwd_path))

        cwds = dict(cwd_rows)
        commands = sorted(_ps_commands(ps_res.stdout, skip_pid=self._self_pid))
        for pid, command in commands:
            for cmd_path in _extract_command_paths(command):
                add_use(
                    cmd_path,
                    pid,
                    "command line",
                    protects_below=not self._is_broad_container(cmd_path),
                )
            for rel_path in _extract_relative_paths(command, cwds.get(pid, "")):
                # A guess from a bare word: it keeps the folder it names, nothing below it.
                add_use(rel_path, pid, "command line", protects_below=False)
        self._commands = [(pid, _fold(command)) for pid, command in commands]
        self._proc_uses = uses
        self._use_paths = sorted((_fold(use[0]), idx) for idx, use in enumerate(uses))
        self._uses_at = {}
        for idx, use in enumerate(uses):
            self._uses_at.setdefault(_fold(use[0]), []).append(idx)

    @staticmethod
    def _forms(path: Path | str) -> tuple[str, ...]:
        """The path as written and with symlinks resolved, the way `lsof` reports it."""
        norm = normalize_open_path(path)
        if not norm:
            return ()
        forms = [norm]
        if norm.startswith("/") and not norm.startswith("//"):
            try:
                forms.append(normalize_open_path(os.path.realpath(norm)))
            except (OSError, ValueError):
                pass
        return tuple(dict.fromkeys(_fold(form) for form in forms))

    def _uses_in(self, target: str) -> list[int]:
        """Indexes of process uses that are target itself or lie beneath it."""
        found = list(self._uses_at.get(target, ()))
        prefix = "/" if target == "/" else target + "/"
        pos = bisect_left(self._use_paths, (prefix, -1))
        while pos < len(self._use_paths) and self._use_paths[pos][0].startswith(prefix):
            found.append(self._use_paths[pos][1])
            pos += 1
        return found

    def _uses_above(self, target: str, scope: str | None) -> list[int]:
        """Indexes of process uses in a folder above target, no higher than scope."""
        found: list[int] = []
        current = target
        while current != scope:
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
            found.extend(idx for idx in self._uses_at.get(current, ()) if self._proc_uses[idx][3])
        return found

    def check(self, target: Path | str, *, scope: Path | str | None = None) -> InUseStatus:
        """Check whether target or anything beneath it is open or used by a process.

        A process that stands in a folder above target (or names one) also counts, because
        a build started in a project uses that project's dependency folders. ``scope`` limits
        this to folders at or below it: pass the project the target belongs to, or target
        itself when it is a unit of its own (a run folder, a worktree), so that a process
        standing in the shared parent does not mark every folder beside each other as used.
        """
        self._ensure_loaded()
        if self._unsure_reason:
            return InUseStatus(in_use=False, unsure=True, reason=self._unsure_reason)

        forms = self._forms(target)
        if any(_REWRITTEN_CHARS_RE.search(form) for form in forms):
            return InUseStatus(
                in_use=False,
                unsure=True,
                reason="the name holds a backslash or a control character",
            )
        scope_forms: tuple[str | None, ...] = (None,)
        if scope is not None:
            scope_forms = self._forms(scope) or (None,)

        found: list[int] = []
        for form in forms:
            found.extend(self._uses_in(form))
            # The scope in the same spelling as this form; a scope that is not above the
            # target limits nothing, so every folder above counts (keep rather than guess).
            limit = next(
                (
                    sc
                    for sc in scope_forms
                    if sc is not None and (form == sc or form.startswith(sc.rstrip("/") + "/"))
                ),
                None,
            )
            found.extend(self._uses_above(form, limit))
        if found:
            _, pid, source, _ = self._proc_uses[min(found)]
            return InUseStatus(
                in_use=True,
                unsure=False,
                reason=f"used by running process {pid} ({source})",
            )

        for form in forms:
            loose = _loose_pattern(form)
            for pid, command in self._commands:
                if form != "/" and (
                    _names_path(command, form) or (loose is not None and loose.search(command))
                ):
                    return InUseStatus(
                        in_use=True,
                        unsure=False,
                        reason=f"used by running process {pid} (command line)",
                    )
            if form in self._open_set:
                return InUseStatus(in_use=True, unsure=False, reason="open handle on path")
            prefix = "/" if form == "/" else form + "/"
            idx = bisect_left(self._open_sorted, prefix)
            if idx < len(self._open_sorted) and self._open_sorted[idx].startswith(prefix):
                return InUseStatus(in_use=True, unsure=False, reason="open handle under path")

        return InUseStatus(in_use=False, unsure=False)

    def check_cwd(self, target: Path | str) -> InUseStatus:
        """Check whether any running process has cwd equal to or beneath target."""
        self._ensure_loaded()
        if self._unsure_reason:
            return InUseStatus(in_use=False, unsure=True, reason=self._unsure_reason)

        found = [
            idx
            for form in self._forms(target)
            for idx in self._uses_in(form)
            if self._proc_uses[idx][2] == "cwd"
        ]
        if found:
            return InUseStatus(
                in_use=True,
                unsure=False,
                reason=f"worktree in use by running process {self._proc_uses[min(found)][1]} (cwd)",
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
