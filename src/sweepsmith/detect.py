"""Ecosystem detection, marker discovery, and symlink boundary checks."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Iterable


ECOSYSTEM_MARKERS: dict[str, tuple[str, ...]] = {
    "node": ("package.json",),
    "python": ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile"),
    "rust": ("Cargo.toml",),
    "gradle": ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"),
    "go": ("go.mod",),
    "swift": ("Package.swift",),
    "cmake": ("CMakeLists.txt",),
}


def normalize_fs_path(path: Path | str) -> str:
    """Normalize path slashes and macOS /private prefix without resolving symlinks."""
    norm = os.path.normpath(os.path.abspath(os.fspath(path)))
    if norm == "/private":
        return "/"
    if norm.startswith("/private/var/") or norm.startswith("/private/tmp/"):
        return norm[len("/private"):]
    return norm


def _is_within_root(candidate_norm: str, root_norm: str) -> bool:
    if root_norm == "/":
        return candidate_norm.startswith("/")
    return candidate_norm == root_norm or candidate_norm.startswith(root_norm + "/")


def is_path_inside_roots(path: Path, roots: Iterable[Path]) -> bool:
    """Return True if lexical/real-parent path lies within at least one allowed root."""
    root_list = list(roots)
    if not root_list:
        return False

    try:
        parent_real = os.path.realpath(path.parent)
        candidate = os.path.normpath(os.path.join(parent_real, path.name))
    except OSError:
        candidate = os.path.normpath(os.path.abspath(os.fspath(path)))

    cand_variants = {candidate, normalize_fs_path(candidate)}
    for root in root_list:
        root_variants = {
            os.path.normpath(os.path.abspath(os.fspath(root))),
            os.path.normpath(os.path.realpath(os.fspath(root))),
            normalize_fs_path(root),
            normalize_fs_path(os.path.realpath(os.fspath(root))),
        }
        for c_var in cand_variants:
            for r_var in root_variants:
                if _is_within_root(c_var, r_var):
                    return True
    return False


def is_symlink_escaping(link_path: Path, roots: Iterable[Path]) -> bool:
    """Detect whether a symlink points outside all allowed roots without following the target."""
    if not os.path.islink(link_path):
        return False
    root_list = list(roots)
    if not root_list:
        return True

    try:
        raw_target = os.readlink(link_path)
    except OSError:
        return True

    if os.path.isabs(raw_target):
        resolved_target = os.path.normpath(raw_target)
    else:
        try:
            parent_real = os.path.realpath(link_path.parent)
        except OSError:
            parent_real = os.path.abspath(os.fspath(link_path.parent))
        resolved_target = os.path.normpath(os.path.join(parent_real, raw_target))

    target_variants = {resolved_target, normalize_fs_path(resolved_target)}
    for root in root_list:
        root_variants = {
            os.path.normpath(os.path.abspath(os.fspath(root))),
            os.path.normpath(os.path.realpath(os.fspath(root))),
            normalize_fs_path(root),
            normalize_fs_path(os.path.realpath(os.fspath(root))),
        }
        for t_var in target_variants:
            for r_var in root_variants:
                if _is_within_root(t_var, r_var):
                    return False
    return True


def _scandir_names(directory: Path) -> dict[str, os.DirEntry[str]]:
    entries: dict[str, os.DirEntry[str]] = {}
    try:
        with os.scandir(directory) as it:
            for entry in it:
                entries[entry.name] = entry
    except OSError:
        return {}
    return entries


def find_present_markers(directory: Path, patterns: Iterable[str]) -> tuple[Path, ...]:
    """Find non-symlink marker entries matching literal names or globs inside directory."""
    entries = _scandir_names(directory)
    if not entries:
        return ()

    matched: list[Path] = []
    seen: set[str] = set()
    for pat in patterns:
        if any(ch in pat for ch in "*?["):
            for name, entry in sorted(entries.items()):
                if name in seen:
                    continue
                if fnmatch.fnmatchcase(name, pat) and not entry.is_symlink():
                    seen.add(name)
                    matched.append(Path(entry.path))
        else:
            entry = entries.get(pat)
            if entry is not None and pat not in seen and not entry.is_symlink():
                seen.add(pat)
                matched.append(Path(entry.path))
    return tuple(matched)


def detect_ecosystems(directory: Path) -> tuple[str, ...]:
    """Return sorted ecosystem identifiers detected via marker files in directory."""
    entries = _scandir_names(directory)
    if not entries:
        return ()

    found: list[str] = []
    for ecosystem, markers in sorted(ECOSYSTEM_MARKERS.items()):
        for marker in markers:
            entry = entries.get(marker)
            if entry is not None and not entry.is_symlink():
                found.append(ecosystem)
                break
    return tuple(found)


__all__ = [
    "ECOSYSTEM_MARKERS",
    "detect_ecosystems",
    "find_present_markers",
    "is_path_inside_roots",
    "is_symlink_escaping",
    "normalize_fs_path",
]
