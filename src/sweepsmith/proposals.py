"""Collects what could be removed, from every source, without judging it.

Sources: the normal scan, places on a Mac that the scan rules do not cover (app caches, the
temp folder, copies browsers make of themselves, data of removed apps, simulators), inventories
written by other tools as JSON, and the lists of Mole (`molelist.py`). `suggest.py` judges.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import shlex
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sweepsmith.model import Item, Verdict
from sweepsmith.molelist import MolePath

DAY = 86400.0
TEMP_MIN_AGE_DAYS = 2.0
CLONE_MIN_AGE_DAYS = 1.0
LEFTOVER_MIN_AGE_DAYS = 30.0
SIMULATOR_MIN_AGE_DAYS = 30.0
INVENTORY_MAX_AGE_DAYS = 9.0

# Kinds that a tool or an app builds again by itself. Everything else is asked about.
REBUILT_KINDS = frozenset(
    {"cache", "deps", "build", "worktree", "clone", "test-temp"}
)
KNOWN_KINDS = REBUILT_KINDS | {
    "temp", "run-folder", "leftover", "model", "docker-image", "docker-cache", "container",
    "simulator", "backup", "app", "tool", "dotfile", "logs", "branch", "job", "download", "other",
}


@dataclass(frozen=True)
class Proposal:
    """One thing somebody proposes to remove."""

    kind: str
    name: str
    paths: tuple[str, ...]
    source: str
    rebuilt: bool = False
    merge: str = ""
    command: str = ""
    back: str = ""
    size_bytes: int | None = None
    last_used: float | None = None
    leave: str = ""
    recheck_by_scan: bool = False


# -- the normal scan ---------------------------------------------------------------------------

_SCAN_KINDS = {
    "deps": "deps",
    "build": "build",
    "caches": "cache",
    "temp": "temp",
    "scratch": "run-folder",
    "logs": "logs",
    "worktree": "worktree",
    "model": "model",
}


def from_scan(items: Iterable[Item]) -> Iterator[Proposal]:
    """Candidates of the scan, plus the report-only things that only a person can decide on."""
    for item in items:
        name = os.path.basename(item.path.rstrip("/")) or item.path
        used = None
        if item.provider == "docker":
            yield from _from_docker(item, name)
            continue
        if item.provider == "processes":
            continue
        if item.kind == "model" and not item.reason.startswith("unsure"):
            if item.path.startswith("//ollama/"):
                model = item.undo.removeprefix("ollama pull ").strip()
                if model and model != item.undo:
                    yield Proposal(
                        "model", model, (), "scan", command=f"ollama rm {model}",
                        back=item.undo, size_bytes=item.size_bytes,
                    )
            elif item.path.startswith("/") and item.undo:
                yield Proposal("model", name, (item.path,), "scan", back=item.undo)
            continue
        if item.verdict is not Verdict.CANDIDATE or not item.path.startswith("/"):
            continue
        kind = _SCAN_KINDS.get(item.kind, "other")
        rebuilt = item.cls == "regenerable" and kind in REBUILT_KINDS
        if kind == "temp" and item.cls == "regenerable":
            kind, rebuilt = "test-temp", True
        if item.rule_id in {"bak-files", "db-dumps"}:
            kind = "backup"
        if item.kind in {"deps", "build", "worktree"}:
            name = f"{os.path.basename(os.path.dirname(item.path))}/{name}"
        yield Proposal(
            kind, name, (item.path,), "scan", rebuilt=rebuilt, merge=kind, back=item.undo,
            last_used=used, recheck_by_scan=True,
        )


def _from_docker(item: Item, name: str) -> Iterator[Proposal]:
    if item.reason.startswith("unsure") or not item.path.startswith("//docker/"):
        return
    if item.kind == "build-cache":
        yield Proposal(
            "docker-cache", name, (), "scan", command="docker builder prune --all",
            size_bytes=item.size_bytes,
        )
    elif item.kind == "image" and not item.reason.startswith("in use"):
        ref = item.undo.removeprefix("docker pull ").strip()
        if ref and ref != item.undo:
            yield Proposal(
                "docker-image", ref, (), "scan", merge="docker-image",
                command=f"docker image rm {ref}", back=item.undo, size_bytes=item.size_bytes,
            )
    elif item.kind == "volume":
        yield Proposal(
            "other", name, (), "scan", size_bytes=item.size_bytes, leave="a Docker volume holds data"
        )


# -- places on a Mac ---------------------------------------------------------------------------


def _children(folder: Path) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(folder) as entries:
            return sorted(entries, key=lambda e: e.name)
    except OSError:
        return []


def _age_days(entry: os.DirEntry[str], now: float) -> float | None:
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return None
    return (now - max(st.st_mtime, st.st_ctime)) / DAY


_MODEL_CACHES = frozenset(
    {"huggingface", "torch", "lm-studio", "whisper", "ollama", "modelscope", "keras", "gpt4all"}
)


# Folders of ~/.cache whose tool is known to fill them again. Any program or person can write there,
# so everything else is looked at like a folder nobody knows.
_TOOL_CACHES = frozenset(
    {
        "bazel", "bazelisk", "bun", "ccache", "coursier", "deno", "electron", "electron-builder",
        "go-build", "golangci-lint", "helm", "jedi", "mypy", "node", "node-gyp", "nix", "npm", "pip",
        "pip-tools", "pipenv", "pnpm", "poetry", "pre-commit", "prisma", "ms-playwright", "puppeteer",
        "pypoetry", "ruff", "sccache", "selenium", "swiftlint", "trivy", "turbo", "typescript", "uv",
        "virtualenv", "yarn", "zig",
    }
)


def app_caches(home: Path) -> Iterator[Proposal]:
    """Single folders of ~/Library/Caches, and of ~/.cache where only known names are caches."""
    for entry in _children(home / "Library" / "Caches"):
        if entry.is_symlink() or entry.name.startswith((".", "com.apple.")):
            continue
        kind = "model" if entry.name.casefold() in _MODEL_CACHES else "cache"
        yield Proposal(
            kind, entry.name, (entry.path,), "mac", rebuilt=kind == "cache", merge=kind
        )
    for entry in _children(home / ".cache"):
        if entry.is_symlink() or entry.name.startswith("."):
            continue
        low = entry.name.casefold()
        kind = "model" if low in _MODEL_CACHES else "cache" if low in _TOOL_CACHES else "other"
        yield Proposal(
            kind, entry.name, (entry.path,), "mac", rebuilt=kind == "cache",
            merge=kind if kind != "other" else "",
        )


def user_temp(tmpdir: Path | None, now: float) -> Iterator[Proposal]:
    """Old entries of the user's temp folder, as one group."""
    if tmpdir is None:
        return
    old = []
    for entry in _children(tmpdir):
        age = _age_days(entry, now)
        if entry.is_symlink() or age is None or age < TEMP_MIN_AGE_DAYS:
            continue
        if entry.name.startswith(("com.apple.", "TemporaryItems")):
            continue
        old.append(entry.path)
    if old:
        yield Proposal("temp", tmpdir.name, tuple(old), "mac", merge="temp")


def browser_clones(tmpdir: Path | None, now: float) -> Iterator[Proposal]:
    """Copies Chromium browsers make of themselves (`*.code_sign_clone`) and leave behind."""
    if tmpdir is None:
        return
    for holder in _children(tmpdir.parent / "X"):
        if holder.is_symlink() or not holder.name.endswith(".code_sign_clone"):
            continue
        old = []
        for entry in _children(Path(holder.path)):
            age = _age_days(entry, now)
            if not entry.is_symlink() and age is not None and age >= CLONE_MIN_AGE_DAYS:
                old.append(entry.path)
        if old:
            name = holder.name.removesuffix(".code_sign_clone").split(".")[-1]
            yield Proposal(
                "clone", name, tuple(old), "mac", rebuilt=True, merge=f"clone:{holder.name}"
            )


_UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$")
_BUNDLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*(\.[A-Za-z0-9_-]+){2,}$")
_LEFTOVER_PARENTS = (
    "Library/Application Support",
    "Library/Containers",
    "Library/HTTPStorages",
    "Library/WebKit",
    "Library/Saved Application State",
)
_APP_FOLDERS = ("/Applications", "/System/Applications", "/System/Library/CoreServices")


def installed_bundle_ids(home: Path, app_folders: Iterable[Path] | None = None) -> set[str] | None:
    """Bundle ids of installed apps and their helpers; None when the app folder is unreadable."""
    folders = (
        list(app_folders)
        if app_folders is not None
        else [Path(p) for p in _APP_FOLDERS] + [home / "Applications"]
    )
    ids: set[str] = set()
    readable = False
    for folder in folders:
        stack = [(folder, 0)]
        while stack:
            current, depth = stack.pop()
            try:
                with os.scandir(current) as entries:
                    listed = list(entries)
            except OSError:
                if depth == 0:
                    continue
                return None
            readable = True
            for entry in listed:
                if entry.name.endswith(".app"):
                    if not _bundle_ids(Path(entry.path), ids):
                        return None
                elif depth < 2 and entry.is_dir(follow_symlinks=False) and "." not in entry.name:
                    stack.append((Path(entry.path), depth + 1))
    return ids if readable and ids else None


def _bundle_ids(app: Path, ids: set[str]) -> bool:
    """Add the ids of an app and the programs inside it. False when the app has no readable id."""
    info = app / "Contents" / "Info.plist"
    try:
        with open(info, "rb") as fh:
            value = plistlib.load(fh).get("CFBundleIdentifier")
    except (OSError, plistlib.InvalidFileException, ValueError, AttributeError):
        return False
    if isinstance(value, str) and value:
        ids.add(value.casefold())
    for part in ("Library/LoginItems", "PlugIns", "XPCServices", "Helpers", "Frameworks"):
        for entry in _children(app / "Contents" / part):
            if entry.name.endswith((".app", ".appex", ".xpc")):
                try:
                    with open(Path(entry.path) / "Contents" / "Info.plist", "rb") as fh:
                        inner = plistlib.load(fh).get("CFBundleIdentifier")
                except (OSError, plistlib.InvalidFileException, ValueError, AttributeError):
                    continue
                if isinstance(inner, str) and inner:
                    ids.add(inner.casefold())
    return True


def _belongs(bundle_id: str, installed: set[str]) -> bool:
    """True when an installed app has this id, a parent of it, or the same maker and product."""
    low = bundle_id.casefold()
    maker = ".".join(low.split(".")[:2]) + "."
    return low in installed or any(
        low.startswith(one + ".") or one.startswith(low + ".") or one.startswith(maker)
        for one in installed
    )


def _holds_documents(container: str) -> bool:
    """True when the container of an app holds files in its Documents: a person made those."""
    folder = os.path.join(container, "Data", "Documents")
    if os.path.islink(folder) or not os.path.isdir(folder):
        return False
    failed: list[OSError] = []
    for _base, _dirs, files in os.walk(folder, onerror=failed.append):
        if any(name not in {".DS_Store", ".localized"} for name in files):
            return True
    return bool(failed)


def app_leftovers(
    home: Path, now: float, app_folders: Iterable[Path] | None = None
) -> Iterator[Proposal]:
    """Data folders whose name is the id of an app that is not installed (any app of that maker)."""
    installed = installed_bundle_ids(home, app_folders)
    if installed is None:
        return
    by_id: dict[str, list[str]] = {}
    for parent in _LEFTOVER_PARENTS:
        for entry in _children(home / parent):
            bundle = entry.name.removesuffix(".savedState").removesuffix(".binarycookies")
            if entry.is_symlink() or not _BUNDLE_RE.match(bundle):
                continue
            if bundle.casefold().startswith("com.apple.") or _belongs(bundle, installed):
                continue
            age = _age_days(entry, now)
            if age is None or age < LEFTOVER_MIN_AGE_DAYS:
                # One fresh folder means something still writes for this app.
                by_id.setdefault(bundle, []).append("")
                continue
            by_id.setdefault(bundle, []).append(entry.path)
    for bundle, paths in sorted(by_id.items()):
        written = next((path for path in paths if path and _holds_documents(path)), "")
        if written:
            yield Proposal("leftover", bundle, (written,), "mac", leave="holds documents")
        elif "" not in paths:
            yield Proposal("leftover", bundle, tuple(paths), "mac", merge="leftover")


def simulators(home: Path, now: float) -> Iterator[Proposal]:
    """Shut down iOS simulators nobody opened for a month (their own tool removes them)."""
    for entry in _children(home / "Library/Developer/CoreSimulator/Devices"):
        if not _UUID_RE.match(entry.name):
            continue
        try:
            with open(Path(entry.path) / "device.plist", "rb") as fh:
                info = plistlib.load(fh)
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
        if not isinstance(info, dict) or info.get("state") != 1:
            continue
        booted = info.get("lastBootedAt")
        used = booted.timestamp() if isinstance(booted, datetime) else None
        if used is not None and now - used < SIMULATOR_MIN_AGE_DAYS * DAY:
            continue
        yield Proposal(
            "simulator", str(info.get("name") or entry.name), (entry.path,), "mac",
            merge="simulator", command=f"xcrun simctl delete {entry.name}", last_used=used,
        )


_CS_DARWIN_USER_TEMP_DIR = 65537


def user_temp_dir(env: Any) -> Path | None:
    """The per-user temp folder of macOS (`.../T`), or None elsewhere.

    The system is asked first: a job can run with a TMPDIR of its own.
    """
    raw = str(env.get("TMPDIR", "")).rstrip("/")
    if sys.platform == "darwin" and not env.get("SWEEPSMITH_ASSUME_MAC"):
        try:
            raw = (os.confstr(_CS_DARWIN_USER_TEMP_DIR) or raw).rstrip("/")
        except (OSError, ValueError):
            pass
    if not raw.startswith("/") or os.path.basename(raw) != "T":
        return None
    return Path(raw)


def from_mac(
    home: Path, now: float, env: Any, app_folders: Iterable[Path] | None = None
) -> list[Proposal]:
    """Everything found in the places above."""
    tmpdir = user_temp_dir(env)
    found: list[Proposal] = []
    found.extend(app_caches(home))
    found.extend(browser_clones(tmpdir, now))
    found.extend(user_temp(tmpdir, now))
    found.extend(app_leftovers(home, now, app_folders))
    found.extend(simulators(home, now))
    return found


# -- Mole --------------------------------------------------------------------------------------


def from_mole(paths: Iterable[MolePath], home: Path) -> Iterator[Proposal]:
    """Mole's list. Only a path inside a cache folder counts as rebuilt; the rest is asked."""
    caches = [str(home / "Library" / "Caches") + "/", str(home / ".cache") + "/"]
    logs = str(home / "Library" / "Logs") + "/"
    library = str(home / "Library") + "/"
    for row in paths:
        targets = _expand(row.path)
        if not targets:
            continue
        in_cache = any(row.path.startswith(prefix) for prefix in caches)
        names = {part.casefold() for part in Path(row.path).parts}
        if names & _MODEL_CACHES:
            kind = "model"
        elif in_cache or (
            # A project may have a folder called "cache" too.
            row.path.startswith(library)
            and names & {"cache", "caches", "code cache", "gpucache", "cachedata"}
        ):
            kind = "cache"
        elif row.path.startswith(logs):
            kind = "logs"
        else:
            kind = "other"
        name = os.path.basename(row.path.removesuffix("/*")) or row.path
        yield Proposal(
            kind, name, targets, "mole", rebuilt=in_cache and kind == "cache",
            merge=f"mole:{row.section or kind}" if kind == "other" else kind,
        )


def _expand(path: str) -> tuple[str, ...]:
    if not path.endswith("/*"):
        return (path,)
    return tuple(entry.path for entry in _children(Path(path[:-2])) if not entry.is_symlink())


# -- inventories of other tools ----------------------------------------------------------------

_NO_WAY_BACK_RE = re.compile(r"^\s*(none|no way|never|yok|-)?\s*($|[;:,.(])", re.IGNORECASE)
_TRASH_RE = re.compile(r"(^|/)[\w.-]*trash[\w.-]*(\s|$)", re.IGNORECASE)


class InventoryError(ValueError):
    """Raised when an inventory file cannot be used."""


def _parse_time(value: object) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def from_inventory(text: str, *, kinds: dict[str, str], now: float) -> list[Proposal]:
    """Candidates of a JSON inventory (its format is in docs/REPORT.md)."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise InventoryError(f"not JSON: {exc}") from exc
    rows = data.get("candidates") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise InventoryError("no 'candidates' list")
    made = _parse_time(data.get("generated"))
    if made is None:
        raise InventoryError("no readable 'generated' time")
    if now - made > INVENTORY_MAX_AGE_DAYS * DAY:
        raise InventoryError(f"older than {INVENTORY_MAX_AGE_DAYS:g} days")
    return [p for p in (_inventory_row(row, kinds) for row in rows) if p is not None]


def _is_git(command: str) -> bool:
    return os.path.basename(command.split(maxsplit=1)[0]) == "git" if command else False


def _inventory_row(row: Any, kinds: dict[str, str]) -> Proposal | None:
    if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"]:
        return None
    raw_kind = str(row.get("kind") or "other")
    kind = kinds.get(raw_kind, raw_kind)
    if kind not in KNOWN_KINDS:
        kind = "other"
    path = row.get("path") if isinstance(row.get("path"), str) else ""
    command = str(row.get("remove") or "").strip()
    named: tuple[str, ...] | None = None
    if command:
        try:
            words = shlex.split(command)
        except ValueError:
            words = []
        if words and _TRASH_RE.search(words[0]):
            # The row is about what its trash command names, which can be single files in `path`.
            named = tuple(word for word in words[1:] if word.startswith("/"))
            command = ""
    back = str(row.get("reinstall") or "").strip()
    size = row.get("size_bytes")
    size = int(size) if isinstance(size, (int, float)) and not isinstance(size, bool) else None
    risk = str(row.get("risk") or "")
    advice = str(row.get("recommendation") or "")
    leave = ""
    if _NO_WAY_BACK_RE.match(back) and not (risk == "low" and advice == "remove"):
        leave = "the only copy, as far as the inventory knows"
    elif not command and not path.startswith("/"):
        leave = "the inventory gives neither a path nor a command"
    if kind == "worktree" and not (risk == "low" and advice == "remove"):
        leave = leave or "its work has not landed, as far as the inventory knows"
    paths: tuple[str, ...]
    if named is not None:
        paths = named
        if not named:
            leave = leave or "its trash command names no path"
    elif _is_git(command) and os.path.isdir(os.path.join(path, ".git")):
        # Branches of a repository: the folder itself is not what goes.
        paths = ()
    else:
        paths = (path,) if path.startswith("/") else ()
    return Proposal(
        kind, row["name"], paths, "inventory",
        rebuilt=risk == "low" and advice == "remove" and kind in REBUILT_KINDS and not command,
        merge=kind if kind != "other" else "", command=command, back=back, size_bytes=size,
        last_used=_parse_time(row.get("last_used")), leave=leave,
    )


def is_mac(env: Any) -> bool:
    """True on macOS (tests set SWEEPSMITH_ASSUME_MAC to look at a made-up home)."""
    return sys.platform == "darwin" or bool(env.get("SWEEPSMITH_ASSUME_MAC"))


__all__ = [
    "KNOWN_KINDS",
    "REBUILT_KINDS",
    "InventoryError",
    "Proposal",
    "app_caches",
    "app_leftovers",
    "browser_clones",
    "from_inventory",
    "from_mac",
    "from_mole",
    "from_scan",
    "installed_bundle_ids",
    "is_mac",
    "simulators",
    "user_temp",
    "user_temp_dir",
]
