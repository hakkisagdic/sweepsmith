"""Allowlisted read-only subprocess runner (the only module importing subprocess)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
from typing import Mapping, Sequence


DEFAULT_TIMEOUT_SECONDS = 10.0

_ALLOWED_COMMANDS = frozenset(
    {"git", "docker", "lsof", "du", "df", "ollama", "mo", "ps", "launchctl"}
)
# `ps` is allowed only with plain selection flags, an `-o` column list and a pid list.
# `-E` and `e` (environment display) are never allowed: process environments stay unread.
_PS_PLAIN_FLAGS = frozenset({"-ww", "-w", "-ax", "-xa", "-A", "-a", "-x"})
_PS_FORMAT_FLAGS = frozenset({"-o", "-axo", "-xao", "-Ao"})
_PS_FORMAT_RE = re.compile(r"^[A-Za-z%_]+=?(,[A-Za-z%_]+=?)*$")
_PS_PIDLIST_RE = re.compile(r"^[0-9]+(,[0-9]+)*$")
_GIT_OBJECT_RE = re.compile(r"^[0-9a-f]{40,64}$")
# A scan started from a git hook inherits these; they would point `git -C` at another repository.
_GIT_LOCATION_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
)
_GIT_BRANCH_FORBIDDEN_SHORT = frozenset("dDmMcCf")
_GIT_BRANCH_FORBIDDEN_LONG = frozenset(
    {
        "--delete",
        "--move",
        "--copy",
        "--force",
        "--set-upstream-to",
        "--unset-upstream",
        "--edit-description",
        "--create-reflog",
    }
)
_DOCKER_FORMAT_SUBCOMMANDS = frozenset({"ps", "images", "inspect"})
_DOCKER_TWO_PART_FORMAT_SUBCOMMANDS = frozenset(
    {("volume", "ls"), ("system", "df"), ("buildx", "du")}
)


class DisallowedCommandError(ValueError):
    """Raised when an argv is outside the read-only allowlist."""


@dataclass(frozen=True)
class RunResult:
    """Outcome of executing an allowlisted read-only command."""

    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    ok: bool
    unsure: bool
    reason: str = ""
    timed_out: bool = False


def _has_docker_format(args: Sequence[str]) -> bool:
    for idx, arg in enumerate(args):
        if arg.startswith("--format=") and len(arg) > len("--format="):
            return True
        if arg == "--format" and idx + 1 < len(args) and bool(args[idx + 1]):
            return True
    return False


def _is_allowed_git(args: Sequence[str]) -> bool:
    idx = 0
    if len(args) >= 2 and args[0] == "-C":
        if not args[1]:
            return False
        idx = 2
    if idx >= len(args):
        return False

    sub = args[idx]
    tail = args[idx + 1 :]

    if sub in {"status", "rev-parse", "merge-base", "for-each-ref"}:
        return "-c" not in tail

    if sub == "ls-remote":
        return "-c" not in tail and not any(
            arg == "-u" or arg.startswith("--upload-pack") for arg in tail
        )

    if sub == "worktree":
        return bool(tail) and tail[0] == "list"

    if sub == "branch":
        if "--list" not in tail:
            return False
        for flag in tail:
            if flag in _GIT_BRANCH_FORBIDDEN_LONG or any(
                flag.startswith(bad + "=") for bad in _GIT_BRANCH_FORBIDDEN_LONG
            ):
                return False
            if flag.startswith("-") and not flag.startswith("--"):
                if any(ch in _GIT_BRANCH_FORBIDDEN_SHORT for ch in flag[1:]):
                    return False
        return True

    if sub == "symbolic-ref":
        positional = 0
        after_double_dash = False
        for arg in tail:
            if not after_double_dash and arg == "--":
                after_double_dash = True
                continue
            if not after_double_dash and arg.startswith("-"):
                if arg in {"-d", "--delete"}:
                    return False
                if arg not in {"-q", "--quiet", "--short", "--recurse", "--no-recurse"}:
                    return False
            else:
                positional += 1
        return positional == 1

    if sub == "check-ignore":
        return len(tail) == 3 and tail[0] == "-q" and tail[1] == "--" and bool(tail[2])

    if sub == "ls-files":
        return list(tail) == ["-v", "-z"]

    if sub == "rev-list":
        if list(tail[:1]) == ["--ignore-missing"]:
            return all(
                arg in {"--no-walk", "--reflog", "--not"} or _GIT_OBJECT_RE.match(arg)
                for arg in tail[1:]
            )
        return (
            len(tail) == 4
            and list(tail[:3]) == ["-n1", "--reflog", "--not"]
            and tail[3].startswith("refs/")
        )

    if sub == "log":
        return list(tail) == ["-1", "--format=%ct"]

    return False


def _is_allowed_docker(args: Sequence[str]) -> bool:
    if not args:
        return False
    if args[0] in _DOCKER_FORMAT_SUBCOMMANDS:
        return _has_docker_format(args[1:])
    if len(args) >= 2 and (args[0], args[1]) in _DOCKER_TWO_PART_FORMAT_SUBCOMMANDS:
        return _has_docker_format(args[2:])
    return False


def _is_allowed_ps(args: Sequence[str]) -> bool:
    idx = 0
    seen_format = False
    while idx < len(args):
        arg = args[idx]
        if arg in _PS_PLAIN_FLAGS:
            idx += 1
        elif arg in _PS_FORMAT_FLAGS:
            if idx + 1 >= len(args) or not _PS_FORMAT_RE.match(args[idx + 1]):
                return False
            seen_format = True
            idx += 2
        elif arg == "-p":
            if idx + 1 >= len(args) or not _PS_PIDLIST_RE.match(args[idx + 1]):
                return False
            idx += 2
        else:
            return False
    return seen_format


def is_allowed_argv(argv: Sequence[str]) -> bool:
    """Return True if argv matches the strict read-only subprocess allowlist."""
    if not argv or not all(isinstance(part, str) and part and "\x00" not in part for part in argv):
        return False

    exe = argv[0]
    if "/" in exe or "\\" in exe:
        p = Path(exe)
        if not p.is_absolute() or ".." in p.parts:
            return False
        cmd = p.name
    else:
        cmd = exe

    if cmd not in _ALLOWED_COMMANDS:
        return False

    rest = list(argv[1:])
    if cmd == "git":
        return _is_allowed_git(rest)
    if cmd == "docker":
        return _is_allowed_docker(rest)
    if cmd in {"lsof", "du", "df"}:
        return True
    if cmd == "ollama":
        return rest == ["list"]
    if cmd == "mo":
        # Mole deletes for good, and some versions start to clean when asked for `clean --help`.
        # One command line passes, word for word.
        return rest == ["clean", "--dry-run"]
    if cmd == "ps":
        return _is_allowed_ps(rest)
    if cmd == "launchctl":
        return rest == ["list"]
    return False


def run_readonly(
    argv: Sequence[str],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    env: Mapping[str, str] | None = None,
    cwd: Path | str | None = None,
) -> RunResult:
    """Execute an allowlisted read-only command, returning unsure on error or timeout."""
    if not is_allowed_argv(argv):
        raise DisallowedCommandError(f"command refused by read-only allowlist: {list(argv)!r}")

    argv_tuple = tuple(argv)
    cmd_name = Path(argv_tuple[0]).name
    run_env = dict(os.environ if env is None else env)
    if cmd_name == "git":
        run_env["GIT_OPTIONAL_LOCKS"] = "0"
        run_env["GIT_TERMINAL_PROMPT"] = "0"
        # A partial clone would download what it is asked about.
        run_env["GIT_NO_LAZY_FETCH"] = "1"
        for name in _GIT_LOCATION_ENV:
            run_env.pop(name, None)

    try:
        proc = subprocess.run(
            list(argv_tuple),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=run_env,
            cwd=str(cwd) if cwd is not None else None,
            stdin=subprocess.DEVNULL,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return RunResult(
            argv=argv_tuple,
            returncode=None,
            stdout="",
            stderr="",
            ok=False,
            unsure=True,
            reason=f"{cmd_name} timed out after {timeout:g}s",
            timed_out=True,
        )
    except OSError as exc:
        return RunResult(
            argv=argv_tuple,
            returncode=None,
            stdout="",
            stderr=str(exc),
            ok=False,
            unsure=True,
            reason=f"{cmd_name} failed: {exc}",
        )

    if proc.returncode != 0:
        return RunResult(
            argv=argv_tuple,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            ok=False,
            unsure=True,
            reason=f"{cmd_name} exited with status {proc.returncode}",
        )

    return RunResult(
        argv=argv_tuple,
        returncode=0,
        stdout=proc.stdout,
        stderr=proc.stderr,
        ok=True,
        unsure=False,
        reason="",
    )


class Runner:
    """Configurable runner wrapper injected via ScanContext."""

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.timeout = timeout
        self.env = dict(env) if env is not None else None

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        cwd: Path | str | None = None,
    ) -> RunResult:
        effective_timeout = self.timeout if timeout is None else timeout
        return run_readonly(
            argv,
            timeout=effective_timeout,
            env=self.env,
            cwd=cwd,
        )


_FORBIDDEN_NOTIFY_BASENAMES = frozenset(
    {"rm", "rmdir", "unlink", "pkill", "killall", "osascript"}
)


def run_notify(
    argv: Sequence[str],
    *,
    stdin_text: str = "",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    env: Mapping[str, str] | None = None,
    cwd: Path | str | None = None,
) -> RunResult:
    """Execute the configured machine.toml notify command with shell=False."""
    if not argv or not all(isinstance(part, str) and part and "\x00" not in part for part in argv):
        raise DisallowedCommandError(f"notify command must be non-empty strings: {list(argv)!r}")

    argv_tuple = tuple(argv)
    cmd_name = Path(argv_tuple[0]).name
    if not cmd_name or cmd_name.lower() in _FORBIDDEN_NOTIFY_BASENAMES:
        raise DisallowedCommandError(f"notify command refused: {list(argv_tuple)!r}")

    run_env = dict(os.environ if env is None else env)
    try:
        proc = subprocess.run(
            list(argv_tuple),
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=run_env,
            cwd=str(cwd) if cwd is not None else None,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return RunResult(
            argv=argv_tuple,
            returncode=None,
            stdout="",
            stderr="",
            ok=False,
            unsure=True,
            reason=f"{cmd_name} timed out after {timeout:g}s",
            timed_out=True,
        )
    except OSError as exc:
        return RunResult(
            argv=argv_tuple,
            returncode=None,
            stdout="",
            stderr=str(exc),
            ok=False,
            unsure=True,
            reason=f"{cmd_name} failed: {exc}",
        )

    if proc.returncode != 0:
        return RunResult(
            argv=argv_tuple,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            ok=False,
            unsure=True,
            reason=f"{cmd_name} exited with status {proc.returncode}",
        )

    return RunResult(
        argv=argv_tuple,
        returncode=0,
        stdout=proc.stdout,
        stderr=proc.stderr,
        ok=True,
        unsure=False,
        reason="",
    )


_FORBIDDEN_MOVER_BASENAMES = frozenset(
    {"rm", "rmdir", "unlink", "srm", "shred", "find", "mo", "mole", "sudo", "sh", "bash", "zsh", "env"}
)


def is_allowed_mover(argv: Sequence[str]) -> bool:
    """True for an absolute program (with fixed arguments) that may be asked to move paths."""
    if not argv or not all(isinstance(part, str) and part and "\x00" not in part for part in argv):
        return False
    program = Path(argv[0])
    return (
        program.is_absolute()
        and ".." not in program.parts
        and program.name.lower() not in _FORBIDDEN_MOVER_BASENAMES
    )


def run_mover(
    argv: Sequence[str],
    paths: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
) -> RunResult:
    """Ask the configured program to move absolute paths away (it must keep a way back)."""
    if not is_allowed_mover(argv):
        raise DisallowedCommandError(f"mover refused: {list(argv)!r}")
    if not paths or not all(p.startswith("/") and "\x00" not in p for p in paths):
        raise DisallowedCommandError("a mover takes absolute paths only")
    return run_notify([*argv, *paths], timeout=timeout, env=env)


__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "DisallowedCommandError",
    "RunResult",
    "Runner",
    "is_allowed_argv",
    "is_allowed_mover",
    "run_mover",
    "run_notify",
    "run_readonly",
]
