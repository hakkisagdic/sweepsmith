"""How much space removing a set of paths would really give back.

`du` counts a block once per file that holds it. On APFS a copy made with `cp -c` (or by an
app that clones itself) shares its blocks with the original, and a hard link shares the whole
file, so removing one of them can free nothing. This module sums the blocks that only the given
paths hold (`frees`) apart from the blocks something else holds too (`shared`).

It only stats and lists; it never opens a file, so access times stay as they are.
"""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import struct
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from time import monotonic as _monotonic

_BLOCK = 512
_CHECK_EVERY = 2_000

_ATTR_CMN_RETURNED_ATTRS = 0x80000000
_ATTR_CMNEXT_PRIVATESIZE = 0x00000008
_ATTR_CMNEXT_CLONEID = 0x00000100
_ATTR_CMNEXT_CLONE_REFCNT = 0x00001000
_FSOPT_NOFOLLOW = 0x00000001
_FSOPT_ATTR_CMN_EXTENDED = 0x00000020


class _AttrList(ctypes.Structure):
    _fields_ = [
        ("bitmapcount", ctypes.c_ushort),
        ("reserved", ctypes.c_uint16),
        ("commonattr", ctypes.c_uint32),
        ("volattr", ctypes.c_uint32),
        ("dirattr", ctypes.c_uint32),
        ("fileattr", ctypes.c_uint32),
        ("forkattr", ctypes.c_uint32),
    ]


@dataclass(frozen=True)
class CloneInfo:
    """What the file system says about the sharing of one file."""

    private_bytes: int
    clone_id: int | None = None
    refs: int | None = None


@lru_cache(maxsize=1)
def _libc() -> ctypes.CDLL | None:
    if sys.platform != "darwin":
        return None
    try:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.getattrlist.restype = ctypes.c_int
        lib.getattrlist.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(_AttrList),
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_ulong,
        ]
    except (AttributeError, OSError):
        return None
    return lib


def clone_info(path: str) -> CloneInfo | None:
    """Private size (and clone id) of one file on macOS, or None when it is not told."""
    lib = _libc()
    if lib is None:
        return None
    wanted = _ATTR_CMNEXT_PRIVATESIZE | _ATTR_CMNEXT_CLONEID | _ATTR_CMNEXT_CLONE_REFCNT
    for forkattr in (wanted, _ATTR_CMNEXT_PRIVATESIZE):
        request = _AttrList(5, 0, _ATTR_CMN_RETURNED_ATTRS, 0, 0, 0, forkattr)
        buf = ctypes.create_string_buffer(128)
        rc = lib.getattrlist(
            os.fsencode(path),
            ctypes.byref(request),
            buf,
            len(buf),
            _FSOPT_NOFOLLOW | _FSOPT_ATTR_CMN_EXTENDED,
        )
        if rc == 0:
            return _parse_clone_info(buf.raw)
        if ctypes.get_errno() != errno.EINVAL:
            return None
    return None


def _parse_clone_info(raw: bytes) -> CloneInfo | None:
    """Read the packed answer of getattrlist: length, returned set, then the attributes."""
    returned_fork = struct.unpack_from("=I", raw, 4 + 16)[0]
    if not returned_fork & _ATTR_CMNEXT_PRIVATESIZE:
        return None
    pos = 4 + 20
    private = struct.unpack_from("=q", raw, pos)[0]
    pos += 8
    clone_id = refs = None
    if returned_fork & _ATTR_CMNEXT_CLONEID:
        clone_id = struct.unpack_from("=Q", raw, pos)[0]
        pos += 8
    if returned_fork & _ATTR_CMNEXT_CLONE_REFCNT:
        refs = struct.unpack_from("=I", raw, pos)[0]
    return CloneInfo(max(0, private), clone_id, refs)


@dataclass
class Measure:
    """Result of measuring one or more paths together."""

    frees: int = 0
    shared: int = 0
    files: int = 0
    last_used: float | None = None
    newest_change: float | None = None
    problem: str = ""
    stopped_at: str = ""
    hits: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        """True when every file was seen."""
        return not self.problem

    @property
    def total(self) -> int:
        """What `du` would say, with each hard link counted once."""
        return self.frees + self.shared


def measure(
    paths: Iterable[str],
    *,
    deadline: float | None = None,
    look: Callable[[str, str, bool], bool] | None = None,
    clone_lookup: Callable[[str], CloneInfo | None] = clone_info,
) -> Measure:
    """Measure paths as one set.

    ``look(folder, name, is_dir)`` is asked about every entry; the paths it answers True for are
    collected in ``hits`` (the caller decides what a hit means). Nothing is followed, and other
    volumes are not entered.
    """
    result = Measure()
    links: dict[tuple[int, int], tuple[int, int, int]] = {}
    clones: dict[int, tuple[int, int, int, int]] = {}
    seen = 0

    def note_time(st: os.stat_result) -> None:
        used = max(st.st_atime, st.st_mtime)
        if result.last_used is None or used > result.last_used:
            result.last_used = used

    def note_change(st: os.stat_result) -> None:
        changed = max(st.st_mtime, st.st_ctime)
        if result.newest_change is None or changed > result.newest_change:
            result.newest_change = changed

    def add_file(path: str, st: os.stat_result) -> None:
        result.files += 1
        allocated = st.st_blocks * _BLOCK
        note_time(st)
        if st.st_nlink > 1:
            key = (st.st_dev, st.st_ino)
            count = links.get(key, (0, 0, 0))[0] + 1
            links[key] = (count, st.st_nlink, allocated)
            return
        if not allocated:
            return
        info = clone_lookup(path) if stat.S_ISREG(st.st_mode) else None
        if info is None or info.private_bytes >= allocated:
            result.frees += allocated
            return
        rest = allocated - info.private_bytes
        result.frees += info.private_bytes
        if info.clone_id is None or not info.refs:
            result.shared += rest
            return
        count, _, biggest, total = clones.get(info.clone_id, (0, 0, 0, 0))
        clones[info.clone_id] = (count + 1, info.refs, max(biggest, rest), total + rest)

    for top in paths:
        try:
            top_st = os.lstat(top)
        except OSError as exc:
            result.problem = result.problem or f"cannot stat {top}: {exc.strerror or exc}"
            continue
        note_change(top_st)
        if not stat.S_ISDIR(top_st.st_mode):
            add_file(top, top_st)
            continue
        stack = [top]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    listed = list(entries)
            except OSError as exc:
                result.problem = result.problem or f"cannot read {current}: {exc.strerror or exc}"
                continue
            for entry in listed:
                seen += 1
                if deadline is not None and seen % _CHECK_EVERY == 0 and _monotonic() >= deadline:
                    result.problem = "time limit reached while measuring"
                    result.stopped_at = entry.path
                    stack.clear()
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    result.problem = result.problem or f"cannot stat {entry.path}: {exc.strerror}"
                    continue
                is_dir = stat.S_ISDIR(st.st_mode)
                note_change(st)
                if look is not None and look(current, entry.name, is_dir):
                    result.hits.append(entry.path)
                if is_dir:
                    if st.st_dev != top_st.st_dev:
                        result.problem = result.problem or f"another volume inside: {entry.path}"
                        continue
                    stack.append(entry.path)
                else:
                    add_file(entry.path, st)
            if result.stopped_at:
                break
        if result.stopped_at:
            break

    for count, nlink, allocated in links.values():
        if count >= nlink:
            result.frees += allocated
        else:
            result.shared += allocated
    for count, refs, biggest, total in clones.values():
        # Every copy is in the set: the blocks they share go too, once.
        if count >= refs:
            result.frees += biggest
            result.shared += total - biggest
        else:
            result.shared += total
    return result


__all__ = ["CloneInfo", "Measure", "clone_info", "measure"]
