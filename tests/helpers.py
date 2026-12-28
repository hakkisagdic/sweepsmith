"""Shared test helpers and isolated sandbox utilities."""

from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

from sweepsmith.run import Runner, RunResult

_FAKE_LSOF_SCRIPT = """#!{python}
import os
import sys
import time

sleep_raw = os.environ.get("FAKE_LSOF_SLEEP", "").strip()
if sleep_raw:
    time.sleep(float(sleep_raw))

stderr_msg = os.environ.get("FAKE_LSOF_STDERR", "")
if stderr_msg:
    sys.stderr.write(stderr_msg + "\\n")

exit_raw = os.environ.get("FAKE_LSOF_EXIT", "0").strip()
exit_code = int(exit_raw) if exit_raw else 0
if exit_code != 0:
    sys.exit(exit_code)

open_file = os.environ.get("FAKE_LSOF_OPEN_FILE", "").strip()
paths = []
if open_file and os.path.exists(open_file):
    with open(open_file, "r", encoding="utf-8") as fh:
        paths.extend(line.strip() for line in fh if line.strip())

inline = os.environ.get("FAKE_LSOF_OPEN_PATHS", "")
if inline:
    paths.extend(line.strip() for line in inline.splitlines() if line.strip())

if paths:
    sys.stdout.write("p1234\\n")
    for p in paths:
        sys.stdout.write(f"n{{p}}\\n")
sys.exit(0)
"""


_FAKE_DU_SCRIPT = """#!{python}
import os
import stat
import sys
import time

targets = []
after_dd = False
for arg in sys.argv[1:]:
    if not after_dd and arg == "--":
        after_dd = True
        continue
    if after_dd or not arg.startswith("-"):
        targets.append(arg)
if not targets:
    targets = ["."]

count_file = os.environ.get("FAKE_DU_COUNT_FILE", "").strip()
if count_file:
    fd = os.open(count_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, f"{{len(targets)}}\\n".encode("utf-8"))
    finally:
        os.close(fd)

sleep_raw = os.environ.get("FAKE_DU_SLEEP", "").strip()
if sleep_raw:
    time.sleep(float(sleep_raw))

stderr_msg = os.environ.get("FAKE_DU_STDERR", "")
if stderr_msg:
    sys.stderr.write(stderr_msg + "\\n")

exit_raw = os.environ.get("FAKE_DU_EXIT", "0").strip()
exit_code = int(exit_raw) if exit_raw else 0
fail_raw = os.environ.get("FAKE_DU_FAIL_PATHS", "")
fail_paths = {{line.strip() for line in fail_raw.splitlines() if line.strip()}}

if exit_code != 0 and not fail_paths:
    sys.exit(exit_code)


def tree_size(path: str) -> int:
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    if not stat.S_ISDIR(st.st_mode):
        return st.st_size
    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                        stack.append(entry.path)
                    else:
                        total += est.st_size
        except OSError:
            continue
    return total


had_error = False
for target in targets:
    if target in fail_paths:
        sys.stderr.write(f"du: {{target}}: simulated failure\\n")
        had_error = True
        continue
    try:
        os.lstat(target)
    except OSError as exc:
        sys.stderr.write(f"du: {{target}}: {{exc.strerror or exc}}\\n")
        had_error = True
        continue
    total = tree_size(target)
    if total == 0:
        kb = 0
    else:
        kb = (total + 1023) // 1024
    sys.stdout.write(f"{{kb}}\\t{{target}}\\n")

if had_error:
    sys.exit(exit_code if exit_code != 0 else 1)
sys.exit(0)
"""


_FAKE_DF_SCRIPT = """#!{python}
import sys
sys.stdout.write("Filesystem 1024-blocks Used Available Capacity iused ifree %iused Mounted on\\n")
sys.stdout.write("/dev/fake 104857600 52428800 52428800 50% 100 1000 10% /\\n")
sys.exit(0)
"""


_FAKE_PS_SCRIPT = """#!{python}
import os
import sys

stderr_msg = os.environ.get("FAKE_PS_STDERR", "")
if stderr_msg:
    sys.stderr.write(stderr_msg + "\\n")

exit_raw = os.environ.get("FAKE_PS_EXIT", "0").strip()
exit_code = int(exit_raw) if exit_raw else 0
if exit_code != 0:
    sys.exit(exit_code)

ps_file = os.environ.get("FAKE_PS_FILE", "").strip()
if ps_file and os.path.exists(ps_file):
    with open(ps_file, "r", encoding="utf-8") as fh:
        sys.stdout.write(fh.read())

inline = os.environ.get("FAKE_PS_OUTPUT", "")
if inline:
    sys.stdout.write(inline)
sys.exit(0)
"""


_FAKE_LAUNCHCTL_SCRIPT = """#!{python}
import os
import sys

exit_raw = os.environ.get("FAKE_LAUNCHCTL_EXIT", "0").strip()
exit_code = int(exit_raw) if exit_raw else 0
if exit_code != 0:
    sys.exit(exit_code)
sys.stdout.write("PID\\tStatus\\tLabel\\n")
sys.exit(0)
"""


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def snapshot_tree(root: Path) -> dict[str, tuple[int, int, int]]:
    """Capture (mtime_ns, ctime_ns, ino) via lstat across an entire tree without following symlinks."""
    records: dict[str, tuple[int, int, int]] = {}
    root_st = os.lstat(root)
    records["."] = (root_st.st_mtime_ns, root_st.st_ctime_ns, root_st.st_ino)
    stack = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            st = os.lstat(entry.path)
            rel = str(Path(entry.path).relative_to(root))
            records[rel] = (st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                stack.append(Path(entry.path))
    return records


class SandboxTestCase(unittest.TestCase):
    """Base TestCase providing temporary directories and fake PATH binaries."""

    def setUp(self) -> None:
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="sweepsmith-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.home = self.tmp / "home"
        self.state_dir = self.tmp / "state"
        self.config_dir = self.tmp / "config"
        self.bin_dir = self.tmp / "bin"
        self.sys_bin = self.tmp / "sys-bin"
        self.work_dir = self.tmp / "work"
        self.tmpdir = self.tmp / "tmpdir"

        for directory in (
            self.home,
            self.state_dir,
            self.config_dir,
            self.bin_dir,
            self.sys_bin,
            self.work_dir,
            self.tmpdir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

        for tool in ("git", "sh", "env"):
            resolved = shutil.which(tool, path="/usr/bin:/bin") or shutil.which(tool)
            if resolved:
                os.symlink(resolved, self.sys_bin / tool)

        py = sys.executable
        _write_executable(self.bin_dir / "lsof", _FAKE_LSOF_SCRIPT.format(python=py))
        _write_executable(self.bin_dir / "du", _FAKE_DU_SCRIPT.format(python=py))
        _write_executable(self.bin_dir / "df", _FAKE_DF_SCRIPT.format(python=py))
        _write_executable(self.bin_dir / "ps", _FAKE_PS_SCRIPT.format(python=py))
        _write_executable(self.bin_dir / "launchctl", _FAKE_LAUNCHCTL_SCRIPT.format(python=py))

        self.now = time.time()
        self.env: dict[str, str] = {
            "PATH": f"{self.bin_dir}:{self.sys_bin}",
            "HOME": str(self.home),
            "TMPDIR": str(self.tmpdir),
            "SWEEPSMITH_HOME": str(self.home),
            "SWEEPSMITH_STATE_DIR": str(self.state_dir),
        }

    def set_mtime_age(
        self, path: Path, age_days: float, *, now: float | None = None
    ) -> None:
        base = self.now if now is None else now
        ts = base - (age_days * 86400.0)
        os.utime(path, (ts, ts), follow_symlinks=False)

    def set_tree_age(
        self, root: Path, age_days: float, *, now: float | None = None
    ) -> None:
        """Set mtime bottom-up so parent directory mtimes are preserved."""
        if root.is_symlink() or not root.is_dir():
            self.set_mtime_age(root, age_days, now=now)
            return
        dirs: list[Path] = [root]
        files: list[Path] = []
        stack = [root]
        while stack:
            current = stack.pop()
            with os.scandir(current) as it:
                for entry in it:
                    p = Path(entry.path)
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        files.append(p)
                    else:
                        dirs.append(p)
                        stack.append(p)
        for f in files:
            self.set_mtime_age(f, age_days, now=now)
        for d in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
            self.set_mtime_age(d, age_days, now=now)

    def write_sized_file(
        self,
        path: Path,
        size_bytes: int,
        *,
        age_days: float = 0.0,
        now: float | None = None,
        fill_byte: bytes = b"x",
    ) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            if size_bytes > 0:
                chunk = fill_byte * min(size_bytes, 65536)
                remaining = size_bytes
                while remaining > 0:
                    to_write = min(remaining, len(chunk))
                    fh.write(chunk[:to_write])
                    remaining -= to_write
        self.set_mtime_age(path, age_days, now=now)
        return path


class CountingRunner(Runner):
    """Thread-safe Runner subclass recording every executed argv."""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        env: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(timeout=timeout, env=env)
        self._lock = threading.Lock()
        self.calls: list[tuple[str, ...]] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        cwd: Path | str | None = None,
    ) -> RunResult:
        with self._lock:
            self.calls.append(tuple(argv))
        return super().run(argv, timeout=timeout, cwd=cwd)

    def count_command(self, name: str) -> int:
        with self._lock:
            return sum(1 for argv in self.calls if argv and Path(argv[0]).name == name)

    @property
    def du_calls(self) -> int:
        return self.count_command("du")
