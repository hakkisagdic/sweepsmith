"""`sweepsmith clones`: every git clone on this machine, and what in it exists nowhere else."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from contextlib import suppress
from datetime import datetime
from pathlib import Path

from sweepsmith.answers import AnswerError, Store
from sweepsmith.clones import ASK, KEEP, LOCAL_KINDS, NOW, PUSH, CloneScan, Row, Users
from sweepsmith.commands.scan import _positive_float
from sweepsmith.commands.suggest import SetupError, add_common_arguments, build_context, build_judge
from sweepsmith.exclude import ExcludeFileError, report_exclude_error

COMMAND_NAME = "clones"
COMMAND_HELP = (
    "List every git clone, linked checkout and loose folder below the roots, with what is only on "
    "this disk. Read-only: writes one list file and nothing else."
)
MARK = "# sweepsmith clones"
GB = 1_000_000_000
_WORDS = {
    "en": {KEEP: "keep", ASK: "ask", PUSH: "push first", NOW: "can go"},
    "tr": {KEEP: "kalır", ASK: "sor", PUSH: "önce gönder", NOW: "kalkabilir"},
}
_COLUMNS = {
    "en": ("ok", "suggestion", "kind", "path", "bytes", "remote", "ours", "branch", "copies", "unpushed",
           "local_branches", "local_tags", "stash", "changed", "untracked", "local_bytes", "data_files",
           "secrets", "checkouts", "last_work", "belongs_to", "codes", "why"),
    "tr": ("onay", "oneri", "tur", "yol", "bayt", "uzak", "bizim", "dal", "kopya", "gonderilmemis",
           "yerel_dal", "yerel_etiket", "stash", "degisen", "izlenmeyen", "yalniz_burada_bayt", "veri_dosyasi",
           "anahtar", "bagli_kopya", "son_is", "ait", "kod", "neden"),
}
_KINDS_TR = {
    "clone": "klon", "bare": "çıplak-klon", "checkout": "çalışma-kopyası", "folder": "klasör",
    "file": "dosya", "secret": "anahtar", "data": "veri", "local": "yerel",
}
_YES_TR = {"yes": "evet", "no": "hayır", "": ""}


def _cell(value: object) -> str:
    """One field on one line; a control character in a name shows as an escape."""
    text = "" if value is None else str(value)
    shown = "".join(ch if ch.isprintable() else ch.encode("unicode_escape", "surrogatepass").decode() for ch in text)
    return shown.replace("\\", "\\\\") if shown == text and "\\" in text else shown


def _fields(row: Row, lang: str) -> list[object]:
    day = datetime.fromtimestamp(row.last_work).strftime("%Y-%m-%d") if row.last_work else ""
    kind, ours = (_KINDS_TR[row.kind], _YES_TR[row.ours]) if lang == "tr" else (row.kind, row.ours)
    return ["", _WORDS[lang][row.suggestion], kind, row.path, row.bytes, row.remote, ours, row.branch,
            row.copies or "", row.unpushed, row.branches, row.tags, row.stash, row.changed, row.untracked,
            row.data_bytes, row.data_files, row.secrets, row.checkouts, day, row.parent,
            ",".join(dict.fromkeys(code for code, _ in row.reasons)), row.why(lang)]


def summary(rows: Sequence[Row], lang: str) -> list[str]:
    """How many of each suggestion, and how large they are together."""
    lines = []
    for code in (NOW, PUSH, ASK, KEEP):
        chosen = [row for row in rows if row.kind not in LOCAL_KINDS and row.suggestion == code]
        sizes = [row.bytes for row in _outermost(chosen) if row.bytes is not None]
        unknown = sum(1 for row in chosen if row.bytes is None)
        size = f"{sum(sizes) / GB:.1f} GB"
        extra = (f", {unknown} boyu ölçülmedi" if lang == "tr" else f", {unknown} not measured") if unknown else ""
        lines.append(f"{_WORDS[lang][code]}: {len(chosen)} ({size}{extra})")
    return lines


def _outermost(rows: Sequence[Row]) -> list[Row]:
    """Without those that lie in another one of the rows, so that nothing is counted twice."""
    paths = {row.path for row in rows}
    kept = []
    for row in rows:
        folder = os.path.dirname(row.path)
        while len(folder) > 1 and folder not in paths:
            folder = os.path.dirname(folder)
        if folder not in paths:
            kept.append(row)
    return kept


def list_text(rows: Sequence[Row], lang: str, now: float, notes: Sequence[str]) -> str:
    """The whole list file."""
    order = {NOW: 0, PUSH: 1, ASK: 2, KEEP: 3}
    whole = [row for row in rows if row.kind not in LOCAL_KINDS]
    whole.sort(key=lambda row: (order[row.suggestion], -(row.bytes or 0), row.path))
    under: dict[str, list[Row]] = {}
    for row in rows:
        if row.kind in LOCAL_KINDS:
            under.setdefault(row.parent, []).append(row)
    lines = [f"{MARK} 1 {datetime.fromtimestamp(now).isoformat(timespec='seconds')}"]
    lines += [f"# {line}" for line in summary(rows, lang)]
    lines += [f"# ! {_cell(note)}" for note in notes]
    lines.append("\t".join(_COLUMNS[lang]))
    for row in whole:
        for one in (row, *under.get(row.path, ())):
            lines.append("\t".join(_cell(value) for value in _fields(one, lang)))
    return "\n".join(lines) + "\n"


def _write(path: Path, text: str) -> None:
    """Write the list for its owner only. A file that is not such a list is never replaced."""
    if path.is_symlink() or path.exists():
        with open(path, encoding="utf-8", errors="replace") as handle:
            if path.is_symlink() or not handle.readline().startswith(MARK):
                raise OSError(None, "exists and is not a list of this command", str(path))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as handle:
        handle.write(text)


def run_clones(args: argparse.Namespace) -> int:
    """Look, write the list, print its summary."""
    try:
        ctx, guard = build_context(args)
        # A refusal given to `answer` holds here too.
        judge = build_judge(ctx, guard, frozenset(Store(ctx.state_dir).declined()))
    except (SetupError, AnswerError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    except ExcludeFileError as exc:
        return report_exclude_error(exc)
    if not ctx.roots and not args.repos_in:
        sys.stderr.write("no folder to look at: pass --root or set roots in machine.toml\n")
        return 2
    lang = args.lang or ctx.machine.suggest_language
    with suppress(OSError):
        os.nice(10)
    ctx.inuse.preload()
    scan = CloneScan(
        ctx, never=guard.owner_list, refused=judge.is_refused, keep_remotes=args.keep_remote or (),
        only_repos=args.repos_in or (), owners=args.ours or (), active_days=args.active_days,
        users=Users(ctx.home, runner=ctx.runner, named_in=args.named_in or ()),
    )
    rows = scan.run()
    if not args.no_sizes:
        scan.measure_sizes(rows)
    text = list_text(rows, lang, ctx.now, ctx.warnings)
    try:
        _write(Path(args.out).expanduser(), text)
    except OSError as exc:
        sys.stderr.write(f"list not written: {exc.strerror or exc}: {args.out}\n")
        return 2
    sys.stdout.write("\n".join([*summary(rows, lang), *(f"! {note}" for note in ctx.warnings), args.out]) + "\n")
    return 0


def register(parser: argparse.ArgumentParser) -> None:
    """Register CLI flags for `sweepsmith clones`."""
    add_common_arguments(parser)
    parser.add_argument("--out", required=True, metavar="FILE", help="The list file (tab-separated).")
    parser.add_argument("--ours", action="append", metavar="OWNER",
                        help="Account or organization whose repositories are yours (repeatable).")
    parser.add_argument("--repos-in", action="append", metavar="PATH",
                        help="Folder to look for clones only; other things in it are not named (repeatable).")
    parser.add_argument("--keep-remote", action="append", metavar="OWNER/NAME",
                        help="Every clone of this repository stays (repeatable).")
    parser.add_argument("--named-in", action="append", metavar="PATH",
                        help="A program's settings file or folder: a clone named there is in use (repeatable).")
    parser.add_argument("--active-days", type=_positive_float, default=7.0, metavar="N",
                        help="A clone worked on in the last N days stays (default 7).")
    parser.add_argument("--no-sizes", action="store_true", help="Do not measure the clones: least disk load.")
    parser.set_defaults(func=run_clones)


__all__ = ["COMMAND_HELP", "COMMAND_NAME", "register", "run_clones"]
