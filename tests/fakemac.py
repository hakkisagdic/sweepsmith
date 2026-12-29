"""A made-up Mac home folder for the tests of `suggest` and `answer` (nothing real is touched)."""

from __future__ import annotations

import json
import os
import plistlib
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

try:
    import helpers
except ImportError:  # pragma: no cover
    from tests import helpers

SRC_ROOT = Path(__file__).resolve().parent.parent / "src"
MIB = 1024 * 1024

_FAKE_MO = """#!{python}
import os, sys
args = sys.argv[1:]
with open({log!r}, "a", encoding="utf-8") as fh:
    fh.write(" ".join(args) + "\\n")
if args == ["--version"]:
    print("Mole version 1.75.0")
elif args == ["analyze", "--json"]:
    print(open({analyze!r}, encoding="utf-8").read())
elif args == ["clean", "--dry-run"]:
    print("DRY RUN, nothing removed")
else:
    os.system("touch " + {ruined!r})
    sys.exit(1)
"""

_FAKE_MOVER = """#!{python}
import os, sys
target = {bin!r}
os.makedirs(target, exist_ok=True)
for path in sys.argv[2:]:
    name = os.path.basename(path)
    while os.path.lexists(os.path.join(target, name)):
        name += "_"
    os.rename(path, os.path.join(target, name))
"""


class FakeMacTestCase(helpers.SandboxTestCase):
    """A home with app caches, clones, leftovers, a temp folder, keys and conversations."""

    def setUp(self) -> None:
        super().setUp()
        self.home = Path(os.path.realpath(self.home))
        self.user_dir = Path(os.path.realpath(self.tmp)) / "folders" / "ab" / "xyz"
        self.temp = self.user_dir / "T"
        self.clones = self.user_dir / "X" / "com.google.Chrome.code_sign_clone"
        self.apps = self.home.parent / "Applications"
        self.bin_trash = Path(os.path.realpath(self.tmp)) / "bin-trash"
        self.mo_log = self.tmp / "mo.log"
        self.mo_ruined = self.tmp / "mo-was-asked-to-delete"
        self.mo_analyze = self.tmp / "analyze.json"
        self.mo_analyze.write_text(
            json.dumps({"path": str(self.home), "entries": [], "total_size": 0}), encoding="utf-8"
        )
        for folder in (self.temp, self.clones, self.apps):
            folder.mkdir(parents=True)
        self.machine_file = self.home / ".config" / "sweepsmith" / "machine.toml"
        self.machine_file.parent.mkdir(parents=True)
        mover = self.bin_dir / "to-bin"
        helpers._write_executable(
            mover, _FAKE_MOVER.format(python=sys.executable, bin=str(self.bin_trash))
        )
        self.settings: dict[str, object] = {
            "trash_cmd": [str(mover), "approved"],
            "suggest_low_gain_gb": 0.0009765625,  # 1 MiB
            "never_suggest": ["keepme*", "~/Data/only-copy"],
        }
        self.write_machine()
        self.env.update(
            {
                "TMPDIR": str(self.temp),
                "SWEEPSMITH_ASSUME_MAC": "1",
                "SWEEPSMITH_APP_FOLDERS": str(self.apps),
                "PYTHONPATH": str(SRC_ROOT),
                "GIT_CONFIG_GLOBAL": os.devnull,
            }
        )

    # -- building ------------------------------------------------------------------------------

    def write_machine(self, **more: object) -> None:
        self.settings.update(more)
        rows = [f"{key} = {json.dumps(value)}" for key, value in self.settings.items()
                if not isinstance(value, dict)]
        for key, value in self.settings.items():
            if isinstance(value, dict):
                rows.append(f"[{key}]")
                rows += [f"{json.dumps(k)} = {json.dumps(v)}" for k, v in value.items()]
        self.machine_file.write_text("\n".join(rows) + "\n", encoding="utf-8")

    def put(self, path: Path, mib: float = 2, age_days: float = 40) -> Path:
        """A file of random-looking bytes, so no file system stores it smaller."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(int(mib * MIB)))
        self.set_mtime_age(path, age_days)
        return path

    def age(self, path: Path, days: float = 40) -> None:
        self.set_tree_age(path, days)

    def app(self, name: str, bundle: str) -> None:
        info = self.apps / f"{name}.app" / "Contents" / "Info.plist"
        info.parent.mkdir(parents=True)
        info.write_bytes(plistlib.dumps({"CFBundleIdentifier": bundle}))

    def build_home(self) -> None:
        """The usual mix."""
        home = self.home
        self.app("Editor", "com.acme.editor")
        self.put(home / "Library/Caches/Homebrew/bottle.tar.gz", 6)
        self.put(home / "Library/Caches/com.acme.editor/blob", 4)
        self.put(home / "Library/Caches/Tiny/one", 0.8)
        self.put(home / "Library/Caches/Small/one", 0.7)
        self.put(home / "Library/Application Support/com.gone.player/db", 3)
        self.put(home / "Library/Containers/com.gone.player/Data/x", 1)
        self.put(home / "Library/Application Support/com.acme.editor/settings", 2)
        self.put(self.temp / "job-1/out.bin", 5)
        self.put(self.temp / "job-2/out.bin", 1)
        self.put(self.clones / "code_sign_clone.aaaa/Chrome", 3)
        self.put(self.clones / "code_sign_clone.bbbb/Chrome", 3)
        for folder in (home / "Library", self.user_dir):
            self.age(folder)

    def fake_mole(self, preview: str = "") -> None:
        helpers._write_executable(
            self.bin_dir / "mo",
            _FAKE_MO.format(
                python=sys.executable,
                log=str(self.mo_log),
                analyze=str(self.mo_analyze),
                ruined=str(self.mo_ruined),
            ),
        )
        listing = self.home / ".config" / "mole" / "clean-list.txt"
        listing.parent.mkdir(parents=True, exist_ok=True)
        listing.write_text(preview, encoding="utf-8")
        self.set_mtime_age(listing, -self.clock_days)

    def inventory(self, rows: list[dict[str, object]], *, days_old: float = 1) -> Path:
        path = self.tmp / "inventory.json"
        made = datetime.now(UTC) + timedelta(days=self.clock_days - days_old)
        path.write_text(
            json.dumps({"generated": made.isoformat(), "candidates": rows}), encoding="utf-8"
        )
        return path

    # -- running -------------------------------------------------------------------------------

    # Change times cannot be set back, so the program runs with a clock that is ahead.
    clock_days = 60.0

    def sweep(self, *args: str, clock_days: float | None = None) -> subprocess.CompletedProcess[str]:
        """Run the command line as a user would."""
        ahead = (self.clock_days if clock_days is None else clock_days) * 86400
        code = (
            "import sys, time\n"
            "real = time.time\n"
            f"time.time = lambda: real() + {ahead}\n"
            "from sweepsmith.cli import main\n"
            "sys.exit(main(sys.argv[1:]))\n"
        )
        return subprocess.run(
            [sys.executable, "-c", code, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env={**self.env, "PYTHONIOENCODING": "utf-8"},
            cwd=str(self.home),
            check=False,
        )

    def suggest(self, *args: str, code: int = 0, **kw: float) -> dict[str, object]:
        proc = self.sweep("suggest", "--new", "--json", *args, **kw)
        self.assertEqual(proc.returncode, code, proc.stderr)
        return json.loads(proc.stdout)

    @staticmethod
    def paths(found: dict[str, object]) -> set[str]:
        return {m["path"] for line in found["lines"] for m in line["members"]}

    def number_of(self, found: dict[str, object], path: Path) -> int:
        for line in found["lines"]:
            if any(m["path"] == str(path) for m in line["members"]):
                return line["number"]
        raise AssertionError(f"{path} is not in the list: {json.dumps(found, indent=1)}")
