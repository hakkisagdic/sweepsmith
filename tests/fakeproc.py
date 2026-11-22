"""Fake `ps`, `lsof`, `launchctl`, `git` and `du` for process tests, plus real-process helpers.

Fake tools are small scripts in a temporary bin folder that print what a test wrote into a
data folder. Real-process helpers start only processes the test owns, each in its own
session with no terminal, and stop only those by exact pid.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

from sweepsmith.run import Runner

_FAKE_PS = """#!{python}
import os, sys
data = os.environ["FAKEPROC_DATA"]
args = sys.argv[1:]
fmt = args[args.index("-o") + 1] if "-o" in args else ""
short_cmd_only = fmt.strip() == "pid=,command="
wanted = None
if "-p" in args:
    wanted = set(args[args.index("-p") + 1].split(","))
    now = os.path.join(data, "ps.now.txt")
    names = sorted(n for n in os.listdir(data) if n.startswith("ps.snap."))
    path = now if os.path.exists(now) else (os.path.join(data, names[-1]) if names else "")
elif short_cmd_only:
    names = sorted(n for n in os.listdir(data) if n.startswith("ps.snap."))
    path = os.path.join(data, names[0]) if names else ""
else:
    counter = os.path.join(data, "ps.count")
    n = int(open(counter).read()) if os.path.exists(counter) else 0
    open(counter, "w").write(str(n + 1))
    names = sorted(n for n in os.listdir(data) if n.startswith("ps.snap."))
    path = os.path.join(data, names[min(n, len(names) - 1)]) if names else ""
real = os.path.join(data, "ps.real")
real_pids = set(open(real).read().split()) if os.path.exists(real) else set()
rows = []
lines = open(path).read().splitlines() if path and os.path.exists(path) else []
for line in lines:
    if not line.strip():
        continue
    pid = line.split(None, 1)[0]
    if wanted is not None and pid not in wanted:
        continue
    if pid in real_pids:
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            continue
    if short_cmd_only:
        parts = line.split(None, 14)
        cmd = parts[14] if len(parts) > 14 else (parts[1] if len(parts) == 2 else "")
        rows.append((pid + " " + cmd).rstrip())
    else:
        rows.append(line)
if wanted is not None and not rows:
    sys.exit(1)
sys.stdout.write("\\n".join(rows) + ("\\n" if rows else ""))
"""

_FAKE_LSOF = """#!{python}
import json, os, sys
data_dir = os.environ["FAKEPROC_DATA"]
data = json.load(open(os.path.join(data_dir, "lsof.json")))
real = os.path.join(data_dir, "ps.real")
real_pids = set(open(real).read().split()) if os.path.exists(real) else set()
args = sys.argv[1:]

def alive(pid_str):
    if pid_str not in real_pids:
        return True
    try:
        os.kill(int(pid_str), 0)
        return True
    except ProcessLookupError:
        return False

out = []
if "-d" in args:
    if "-p" in args:
        wanted = args[args.index("-p") + 1].split(",")
        missing = False
        for pid in wanted:
            if pid in data["cwd"] and alive(pid):
                out += ["p" + pid, "n" + data["cwd"][pid]]
            else:
                missing = True
        sys.stdout.write("\\n".join(out) + ("\\n" if out else ""))
        sys.exit(1 if missing else 0)
    for pid, cwd in sorted(data["cwd"].items()):
        if alive(pid):
            out += ["p" + pid, "n" + cwd]
    sys.stdout.write("\\n".join(out) + ("\\n" if out else ""))
    sys.exit(0)
if "-iTCP" in args:
    for pid, ports in sorted(data["listen"].items()):
        if alive(pid):
            out.append("p" + pid)
            out += ["n*:" + str(port) for port in ports]
    sys.stdout.write("\\n".join(out) + ("\\n" if out else ""))
    sys.exit(0)
for pid, paths in sorted(data.get("open", dict()).items()):
    if alive(pid):
        out.append("p" + pid)
        out += ["n" + p for p in paths]
sys.stdout.write("\\n".join(out) + ("\\n" if out else ""))
"""

_FAKE_LAUNCHCTL = """#!{python}
import os, sys
path = os.path.join(os.environ["FAKEPROC_DATA"], "launchctl.txt")
sys.stdout.write(open(path).read() if os.path.exists(path) else "PID\\tStatus\\tLabel\\n")
"""

_FAKE_GIT = """#!{python}
import json, os, sys
data = json.load(open(os.path.join(os.environ["FAKEPROC_DATA"], "git.json")))
sys.stdout.write(data["stdout"])
sys.exit(data["rc"])
"""


def _etime(seconds: float) -> str:
    total = int(seconds)
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days}-{hours:02d}:{minutes:02d}:{secs:02d}"
    if hours:
        return f"{hours:d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _cputime(seconds: float) -> str:
    whole = int(seconds)
    cents = round((seconds - whole) * 100)
    return f"{whole // 60}:{whole % 60:02d}.{cents:02d}"


def ps_row(
    pid: int,
    ppid: int,
    command: str,
    *,
    elapsed: float = 3600.0,
    cputime: float = 0.0,
    cpu: float = 0.0,
    rss_kb: int = 1024,
    tty: str = "??",
    stat: str = "S",
    uid: int | None = None,
    started: str | None = None,
) -> str:
    """One `ps` line in the tool's fixed column format."""
    lstart = started or time.strftime(
        "%a %b %e %H:%M:%S %Y", time.localtime(time.time() - elapsed)
    )
    owner = os.getuid() if uid is None else uid
    return (
        f"{pid} {ppid} {owner} {lstart} {_etime(elapsed)} {_cputime(cputime)} "
        f"{cpu:.1f} {rss_kb} {stat} {tty} {command}"
    )


class FakeProcs:
    """A bin folder with fake process tools and the data they print."""

    def __init__(self, root: Path) -> None:
        self.bin = root / "fakeproc-bin"
        self.data = root / "fakeproc-data"
        self.bin.mkdir(parents=True, exist_ok=True)
        self.data.mkdir(parents=True, exist_ok=True)
        py = sys.executable
        for name, body in (
            ("ps", _FAKE_PS),
            ("lsof", _FAKE_LSOF),
            ("launchctl", _FAKE_LAUNCHCTL),
            ("git", _FAKE_GIT),
            ("du", helpers._FAKE_DU_SCRIPT),
        ):
            script = self.bin / name
            script.write_text(body.format(python=py), encoding="utf-8")
            script.chmod(0o755)
        self.set_ps([])
        self.set_lsof({}, {})
        self.set_git("", 0)

    def runner(self) -> Runner:
        env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(self.data),
            "FAKEPROC_DATA": str(self.data),
        }
        return Runner(timeout=20.0, env=env)

    def set_ps(self, *snapshots: Sequence[str]) -> None:
        """Successive answers of the full process table (the last one repeats)."""
        for old in self.data.glob("ps.snap.*"):
            old.unlink()
        (self.data / "ps.count").write_text("0", encoding="utf-8")
        for idx, rows in enumerate(snapshots):
            (self.data / f"ps.snap.{idx:02d}.txt").write_text(
                "\n".join(rows) + ("\n" if rows else ""), encoding="utf-8"
            )

    def set_ps_now(self, rows: Sequence[str]) -> None:
        """What `ps -p PID` answers (used by the re-check right before stopping)."""
        (self.data / "ps.now.txt").write_text("\n".join(rows) + "\n", encoding="utf-8")

    def mark_real(self, pids: Sequence[int]) -> None:
        """Rows of these pids vanish when the real pid is gone."""
        (self.data / "ps.real").write_text(" ".join(str(p) for p in pids), encoding="utf-8")

    def set_lsof(
        self,
        cwd: Mapping[int, str],
        listen: Mapping[int, Sequence[int]],
        open_files: Mapping[int, Sequence[str]] | None = None,
    ) -> None:
        payload = {
            "cwd": {str(k): v for k, v in cwd.items()},
            "listen": {str(k): list(v) for k, v in listen.items()},
            "open": {str(k): list(v) for k, v in (open_files or {}).items()},
        }
        (self.data / "lsof.json").write_text(json.dumps(payload), encoding="utf-8")

    def set_launchctl(self, text: str) -> None:
        (self.data / "launchctl.txt").write_text(text, encoding="utf-8")

    def set_git(self, stdout: str, rc: int) -> None:
        (self.data / "git.json").write_text(json.dumps({"stdout": stdout, "rc": rc}), encoding="utf-8")


# --- real processes (the test owns them) -------------------------------------------

_DOUBLE_FORK = (
    "import subprocess, sys\n"
    "p = subprocess.Popen(sys.argv[2:], cwd=sys.argv[1], start_new_session=True,\n"
    "    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    "print(p.pid)\n"
)


def start_detached(argv: Sequence[str], cwd: Path, env: Mapping[str, str] | None = None) -> int:
    """Start argv so its parent is pid 1 (double fork) and it has no terminal. Returns its pid."""
    done = subprocess.run(
        [sys.executable, "-c", _DOUBLE_FORK, str(cwd), *argv],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
        env=dict(env) if env is not None else None,
    )
    return int(done.stdout.strip())


def start_child(argv: Sequence[str], cwd: Path, env: Mapping[str, str] | None = None) -> subprocess.Popen[bytes]:
    """Start argv as a direct child with no terminal."""
    return subprocess.Popen(
        list(argv),
        cwd=str(cwd),
        env=dict(env) if env is not None else None,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def stop_own(pid: int) -> None:
    """Cleanup for a process this test started: exact pid, ignore if already gone."""
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def wait_dead(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return True
        time.sleep(0.05)
    return not pid_alive(pid)


@lru_cache(maxsize=1)
def real_tools_work() -> bool:
    """True when real `ps` and `lsof` can read this process (not blocked by a sandbox)."""
    runner = Runner(timeout=5.0)
    me = str(os.getpid())
    ps_res = runner.run(["ps", "-ww", "-p", me, "-o", "pid=,command="])
    if not ps_res.ok:
        return False
    lsof_res = runner.run(["lsof", "-a", "-p", me, "-d", "cwd", "-Fpn"])
    return lsof_res.ok and "p" + me in lsof_res.stdout
