"""Owner-only creation of the tool's saved scans, free-space log and alarm state."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TextIO

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def make_private_dir(path: Path) -> None:
    """Create path and its missing parents with mode 0700; existing folders are left alone."""
    missing = [p for p in (path, *path.parents) if not p.is_dir()]
    for folder in reversed(missing):
        folder.mkdir(mode=PRIVATE_DIR_MODE, exist_ok=True)


def _private_opener(path: str, flags: int) -> int:
    return os.open(path, flags, PRIVATE_FILE_MODE)


def open_private(path: Path, mode: str) -> TextIO:
    """Open a text file for writing with mode 0600, tightening a file that already exists.

    A link in place of the file was put there on purpose: it is still written through, but the
    permissions of what it points to (a shared file, a device) are not ours to change.
    """
    handle = open(path, mode, encoding="utf-8", opener=_private_opener)
    try:
        info = os.fstat(handle.fileno())
        if stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) & 0o077 and not path.is_symlink():
            os.fchmod(handle.fileno(), PRIVATE_FILE_MODE)
    except (AttributeError, NotImplementedError, OSError):
        pass  # no chmod on this system or volume, or another user's file: it is still written
    return handle


__all__ = ["PRIVATE_DIR_MODE", "PRIVATE_FILE_MODE", "make_private_dir", "open_private"]
