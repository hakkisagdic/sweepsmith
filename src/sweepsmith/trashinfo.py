"""Read-only macOS Trash size measurement and owner emptying advice."""

from __future__ import annotations

import math
import os
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

BYTES_PER_GB = 1024**3
DEFAULT_TRASH_ADVICE_GB = 20.0


@dataclass(frozen=True)
class TrashReport:
    """Measured size and advice status for the Trash folder."""

    path: Path
    known: bool
    size_bytes: int | None
    threshold_gb: float
    advice_recommended: bool
    status_line: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize Trash measurement to a JSON-compatible dict."""
        return {
            "path": os.fspath(self.path),
            "known": self.known,
            "size_bytes": self.size_bytes,
            "threshold_gb": self.threshold_gb,
            "advice_recommended": self.advice_recommended,
            "status": self.status_line,
            "error": self.error,
        }


def resolve_trash_dir(
    trash_dir: Path | str | None = None,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the Trash directory path from explicit arg, env var, or home."""
    if trash_dir is not None:
        return Path(trash_dir)
    active_env = os.environ if env is None else env
    env_trash = active_env.get("SWEEPSMITH_TRASH_DIR", "").strip()
    if env_trash:
        return Path(env_trash)
    if home is not None:
        base_home = home
    else:
        env_home = active_env.get("SWEEPSMITH_HOME", "").strip()
        base_home = Path(env_home) if env_home else Path.home()
    return base_home / ".Trash"


def format_gb_value(size_bytes: int) -> str:
    """Format byte size in GiB as whole number when clean or 1 decimal place."""
    gb = size_bytes / BYTES_PER_GB
    rendered = f"{gb:.1f}"
    return rendered.removesuffix(".0")


def _walk_trash_bytes(root: Path) -> int:
    """Sum apparent byte sizes under root; fail closed on any unreadable path."""
    st = os.lstat(root)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Trash path is not a directory: {root}")

    total = 0
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as it:
            for entry in it:
                est = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                    stack.append(Path(entry.path))
                else:
                    total += est.st_size
    return total


def measure_trash(
    trash_dir: Path | str | None = None,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    threshold_gb: float = DEFAULT_TRASH_ADVICE_GB,
    size_fn: Callable[[Path], int | None] | None = None,
) -> TrashReport:
    """Measure Trash folder size read-only and build owner advice line."""
    resolved = resolve_trash_dir(trash_dir, home=home, env=env)
    effective_threshold = (
        float(threshold_gb)
        if not isinstance(threshold_gb, bool)
        and isinstance(threshold_gb, (int, float))
        and math.isfinite(float(threshold_gb))
        and float(threshold_gb) >= 0
        else DEFAULT_TRASH_ADVICE_GB
    )

    try:
        raw_size = size_fn(resolved) if size_fn is not None else _walk_trash_bytes(resolved)
    except OSError as exc:
        return TrashReport(
            path=resolved,
            known=False,
            size_bytes=None,
            threshold_gb=effective_threshold,
            advice_recommended=False,
            status_line="Trash size unknown",
            error=str(exc),
        )

    if raw_size is None or isinstance(raw_size, bool) or raw_size < 0:
        return TrashReport(
            path=resolved,
            known=False,
            size_bytes=None,
            threshold_gb=effective_threshold,
            advice_recommended=False,
            status_line="Trash size unknown",
            error="size unavailable",
        )

    size_bytes = int(raw_size)
    advice = size_bytes > (effective_threshold * BYTES_PER_GB)
    gb_text = format_gb_value(size_bytes)
    if advice:
        status_line = (
            f"Trash holds {gb_text} GB: emptying is recommended (only the owner empties it)"
        )
    else:
        status_line = f"Trash holds {gb_text} GB"

    return TrashReport(
        path=resolved,
        known=True,
        size_bytes=size_bytes,
        threshold_gb=effective_threshold,
        advice_recommended=advice,
        status_line=status_line,
    )


__all__ = [
    "BYTES_PER_GB",
    "DEFAULT_TRASH_ADVICE_GB",
    "TrashReport",
    "format_gb_value",
    "measure_trash",
    "resolve_trash_dir",
]
