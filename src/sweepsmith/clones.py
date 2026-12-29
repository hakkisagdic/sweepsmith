"""Facts about every git clone on this machine: what is only here, and who uses it. Read-only.

The question is whether a clone can leave the disk because everything in it is on its origin. A
"no" can hide in many places: commits, tags, the stash, changed or untracked files, ignored files
no tool makes again, a linked checkout, a scheduled job that starts a script in it. `clones` looks
at all of them and never guesses: what gets no answer stays.

Git's own remote-tracking refs are only a memory of the last fetch, so the live refs of the origin
(`git ls-remote`) decide what counts as pushed. Nothing is fetched, written or locked.
"""

from __future__ import annotations

import glob
import os
import plistlib
import re
import shutil
import stat
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sweepsmith.engine import can_descend
from sweepsmith.exclude import same_name_key
from sweepsmith.gitstate import (
    RawWorktree,
    _is_rebuildable_ignored,
    _parse_status_z,
    parse_worktree_porcelain,
)
from sweepsmith.neversuggest import is_secret_name
from sweepsmith.realsize import measure
from sweepsmith.wholefolder import _hidden_from_status, _monotonic

LOCAL_KINDS = frozenset({"secret", "data", "local"})
KEEP, ASK, PUSH, NOW = "keep", "ask", "push-first", "now"
_HANGS = {KEEP: "keep-in", ASK: "ask-in", PUSH: "push-in"}
_ORDER = {NOW: 0, PUSH: 1, ASK: 2, KEEP: 3}
DAY = 86400.0
REMOTE_TIMEOUT = 45.0
GIT_TIMEOUT = 120.0
_ARGS_AT_ONCE = 4000    # object names in one command line
_TEXT_MAX = 1024 * 1024
LOCAL_ROWS_MAX = 500    # lines of files that are only here, for one clone

_DATA_SUFFIXES = (
    ".db", ".sqlite", ".sqlite3", ".sql", ".dump", ".bak", ".csv", ".tsv", ".xlsx", ".xls", ".parquet",
    ".jsonl", ".ndjson", ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".gguf", ".safetensors", ".onnx",
    ".pt", ".pth", ".bin", ".npy", ".npz", ".h5", ".pkl", ".mp4", ".mov", ".wav", ".mp3", ".psd", ".pdf",
    ".docx", ".pptx",
)
_SETTINGS = (".sh", ".zsh", ".py", ".js", ".json", ".toml", ".yaml", ".yml", ".conf", ".plist", ".env")
_JUNK = frozenset({".DS_Store", "Thumbs.db", ".localized"})
_NO_LOOK = frozenset({"node_modules", ".venv", "venv", "__pycache__"})
# Written again by the tool that made them; git already says that they do not belong to the project.
_TOOL_CACHES = frozenset({
    ".mypy_cache", ".ruff_cache", ".pytest_cache", ".hypothesis", ".tox", ".nox", ".turbo", ".parcel-cache",
    ".svelte-kit", ".nuxt", ".astro", ".expo", ".dart_tool", ".eggs", ".ipynb_checkpoints", ".coverage",
    ".eslintcache", ".idea", "coverage", "htmlcov", "test-results", "playwright-report", "storybook-static",
})
_STATES = (
    "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_LOG", "rebase-merge", "rebase-apply",
    "index.lock",
)
_URL_RE = re.compile(
    r"^(?:[a-z+]+://)?(?:[^/@]*@)?(?P<host>[^/:]+)[:/]+(?:\d+/)?(?P<path>.+?)(?:\.git)?/*$", re.IGNORECASE
)
_HEX_RE = re.compile(r"^[0-9a-f]{40,64}$")

# code -> (suggestion, English, Turkish)
REASONS: dict[str, tuple[str, str, str]] = {
    "listed": (KEEP, "on the list of what stays", "dokunma listende"),
    "refused": (KEEP, "refused before, or something in it was", "daha önce hayır denmiş (kendisine ya da içindekine)"),
    "process": (KEEP, "a running process uses it", "çalışan bir süreç kullanıyor"),
    "process?": (KEEP, "whether a process uses it is not known", "kullanan süreç var mı bilinmiyor"),
    "job": (KEEP, "named by {what}", "{what} onu kullanıyor"),
    "recent": (KEEP, "worked on {what} days ago", "{what} gün önce çalışılmış"),
    "git": (KEEP, "git gave no answer: {what}", "git cevap vermedi: {what}"),
    "keep-in": (KEEP, "{what}, which hangs on it, stays", "ona bağlı {what} kalıyor"),
    "ask-in": (ASK, "{what}, which hangs on it, needs an answer", "ona bağlı {what} için karar gerekiyor"),
    "push-in": (PUSH, "{what}, which hangs on it, is not on origin yet", "ona bağlı {what} önce gönderilecek"),
    "many": (KEEP, "{what} local entries, too many to list", "tek tek yazılamayacak kadar çok ({what}) yerel öğe"),
    "origin?": (KEEP, "its origin gave no answer", "GitHub'daki asıl depo cevap vermedi"),
    "locked": (KEEP, "a locked checkout", "kilitli çalışma kopyası"),
    "under-way": (KEEP, "a merge, rebase or lock is open", "yarıda birleştirme ya da kilit var"),
    "lends": (KEEP, "another clone reads its objects", "başka bir kopya nesnelerini buradan okuyor"),
    "missing": (KEEP, "its folder is gone, only git's record is left", "klasörü yok, git kaydı kalmış"),
    "time": (KEEP, "not looked at, time was up", "süre yetmedi, bakılmadı"),
    "no-origin": (ASK, "has no origin", "GitHub'da aslı yok"),
    "local-origin": (ASK, "its origin is a folder on this disk", "aslı GitHub değil, bu diskte bir klasör"),
    "not-ours": (ASK, "has own work, but its origin is not ours", "içinde bizim iş var ama asıl depo bizim değil"),
    "secret": (ASK, "{what} files with keys or passwords", "{what} anahtar ya da parola dosyası"),
    "data": (ASK, "{what} data files that are not in git", "git'te olmayan {what} veri dosyası"),
    "ignored": (ASK, "{what} ignored entries no tool makes again", "yeniden üretilemeyen {what} yok sayılmış öğe"),
    "submodule": (ASK, "holds the repository of a submodule", "içinde alt modülün deposu var"),
    "hidden": (ASK, "holds changes git was told to hide", "git'e gizletilmiş değişiklik var"),
    "lfs": (ASK, "holds large files of git-lfs", "git-lfs büyük dosyaları var"),
    "inner": (ASK, "holds another repository", "içinde başka bir depo var"),
    "folder": (ASK, "not in git at all", "hiç git'te değil"),
    "commits": (PUSH, "{what} commits that are not on origin", "gönderilmemiş {what} commit"),
    "moved": (PUSH, "origin moved on: fetch and compare first", "GitHub'daki depo ilerlemiş: önce çekip karşılaştır"),
    "tags": (PUSH, "{what} tags that are only here", "yalnız burada {what} etiket"),
    "refs": (PUSH, "{what} other refs that are only here", "yalnız burada {what} başka git kaydı"),
    "stash": (PUSH, "{what} stashes", "{what} stash"),
    "changed": (PUSH, "{what} changed files", "kaydedilmemiş {what} dosya"),
    "untracked": (PUSH, "{what} untracked entries", "git'e eklenmemiş {what} öğe"),
    "old-commits": (NOW, "{what} replaced commits, only in git's log", "{what} eskimiş commit, yalnız git günlüğünde"),
    "logs": (NOW, "{what} ignored log files", "yok sayılmış {what} günlük dosyası"),
    "checkouts": (NOW, "its linked checkouts go first", "önce bağlı çalışma kopyaları kalkar"),
    "empty": (NOW, "empty", "boş"),
    "all-there": (NOW, "everything is on origin", "her şeyi GitHub'da"),
}


@dataclass
class Row:
    """One line of the list: a clone, a linked checkout, a loose folder, or a file that is only here."""

    kind: str
    path: str
    remote: str = ""
    ours: str = ""
    branch: str = ""
    copies: int = 0
    unpushed: int = 0
    branches: int = 0
    tags: int = 0
    stash: int = 0
    changed: int = 0
    untracked: int = 0
    data_bytes: int = 0
    data_files: int = 0
    secrets: int = 0
    files: int = 0
    checkouts: int = 0
    last_work: float | None = None
    bytes: int | None = None
    parent: str = ""
    head: str = ""
    reasons: list[tuple[str, str]] = field(default_factory=list)

    def add(self, code: str, what: object = "") -> None:
        """Note a reason once."""
        if (code, str(what)) not in self.reasons:
            self.reasons.append((code, str(what)))

    @property
    def suggestion(self) -> str:
        """The most careful answer any of the reasons gives."""
        return max((REASONS[code][0] for code, _ in self.reasons), key=_ORDER.__getitem__, default=KEEP)

    def why(self, lang: str) -> str:
        """The reasons in words, the deciding ones first."""
        rows = sorted(self.reasons, key=lambda r: -_ORDER[REASONS[r[0]][0]])
        index = 2 if lang == "tr" else 1
        return "; ".join(str(REASONS[code][index]).format(what=what) for code, what in rows)


def remote_name(url: str) -> str:
    """`host/owner/name` of a remote; never the login that can stand in its address."""
    if url.startswith(("/", "file:", ".", "~")):
        return "local:" + url.removeprefix("file://")
    found = _URL_RE.match(url)
    return f"{found['host'].lower()}/{found['path'].strip('/')}" if found else "unreadable"


# -- where the clones are ----------------------------------------------------------------------


def _is_bare(names: set[str]) -> bool:
    return {"HEAD", "objects", "refs"} <= names


def discover(ctx: Any, only_repos: Sequence[str] = ()) -> tuple[list[str], list[str]]:
    """(folders with a repository, everything else below the roots, at the highest level).

    In the ``only_repos`` folders, which may be personal ones, nothing else is named.
    """
    repos: list[str] = []
    loose: list[str] = []
    seen: set[str] = set()
    for root in (*ctx.roots, *only_repos):
        top = os.path.normpath(os.fspath(root))
        if os.path.islink(top) or not os.path.isdir(top):
            ctx.warnings.append(f"root is not a folder: {top}")
            continue
        if _repo_at(top):
            found = [top]
            rest: list[str] = []
        else:
            found, rest = _below(top, ctx, only_repos)
            if rest == [top]:
                rest = [entry.path for entry in _entries(top, ctx)]
        repos += [path for path in found if _new(path, seen)]
        if root not in only_repos:
            loose += [path for path in rest if _new(path, seen)]
    return repos, [path for path in loose if not os.path.islink(path)]


def _new(path: str, seen: set[str]) -> bool:
    real = os.path.realpath(path)
    if real in seen:
        return False
    seen.add(real)
    return True


def _repo_at(path: str) -> bool:
    if os.path.lexists(os.path.join(path, ".git")):
        return True
    try:
        return _is_bare(set(os.listdir(path)))
    except OSError:
        return False


def may_enter(path: str, ctx: Any, tops: Sequence[str] = ()) -> bool:
    return can_descend(
        path, home=ctx.home, state_dir=ctx.state_dir, machine_config_path=ctx.machine_config_path,
        extra_protected=ctx.machine.protected, roots=(*ctx.roots, *map(Path, tops)),
    )


def _entries(path: str, ctx: Any) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(path) as it:
            return sorted(it, key=lambda entry: entry.name)
    except OSError as exc:
        ctx.warnings.append(f"cannot read {path}: {exc.strerror or exc}")
        return []


def _below(top: str, ctx: Any, tops: Sequence[str] = ()) -> tuple[list[str], list[str]]:
    """Repositories below a folder, and what stands beside them. No repository: ([], [top])."""
    entries = _entries(top, ctx)
    repos: list[str] = []
    loose: list[str] = []
    for entry in entries:
        found: list[str] = []
        rest = [entry.path]
        if (
            entry.is_dir(follow_symlinks=False)
            and entry.name not in _NO_LOOK
            and may_enter(entry.path, ctx, tops)
        ):
            if _repo_at(entry.path):
                found, rest = [entry.path], []
            else:
                found, rest = _below(entry.path, ctx, tops)
        repos += found
        loose += rest
    return (repos, loose) if repos else ([], [top])


# -- who uses a folder -------------------------------------------------------------------------


class Users:
    """Scheduled jobs, shell settings and links that name a folder."""

    def __init__(self, home: Path, *, runner: Any = None, named_in: Sequence[str] = (), system: bool = True) -> None:
        self.home = os.path.normpath(os.fspath(home))
        self.texts: list[tuple[str, str]] = []
        self.links: list[tuple[str, str]] = []
        job_folders = [os.path.join(self.home, "Library/LaunchAgents")]
        if system:
            job_folders += ["/Library/LaunchAgents", "/Library/LaunchDaemons"]
        for folder in job_folders:
            for path in self._files(folder, ".plist"):
                self._job(path)
        for name in (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile",
                     ".claude/settings.json", ".claude/settings.local.json", ".cursor/mcp.json", ".gitconfig"):
            text = self._text(os.path.join(self.home, name))
            if text:
                self.texts.append((f"~/{name}", self._plain(text)))
        bins = [os.path.join(self.home, name) for name in
                (".local/bin", "bin", ".claude", ".claude/skills", ".claude/agents", ".claude/commands")]
        if system:
            bins += ["/usr/local/bin", "/opt/homebrew/bin", "/opt/homebrew/lib/node_modules"]
        for folder in bins:
            for path in self._files(folder, ""):
                if os.path.islink(path):
                    self.links.append((path, os.path.realpath(path).casefold()))
                elif folder.endswith("bin"):
                    self._words(path, self._short(path))
        for given in named_in:
            for path in _settings_below(os.path.normpath(os.path.expanduser(given))):
                self._words(path, self._short(path))
        if runner is not None and shutil.which("docker"):
            got = runner.run(["docker", "ps", "-a", "--no-trunc", "--format", "{{.Names}}\t{{.Mounts}}"])
            for line in got.stdout.splitlines() if got.ok else ():
                name, _, mounts = line.partition("\t")
                self.texts.append((f"container {name}", self._plain(mounts.replace("/host_mnt/", "/"))))
        # Python tools installed from a working copy point back to it from here.
        for base in (".local/share/uv/tools", ".local/pipx/venvs", ".local/share/pipx/venvs"):
            for path in glob.glob(os.path.join(self.home, base, "*/lib/python*/site-packages/*.pth")):
                self._words(path, "tool " + os.path.relpath(path, os.path.join(self.home, base)).split("/")[0])

    def _words(self, path: str, label: str) -> None:
        text = self._text(path)
        if text and "\x00" not in text:
            self.texts.append((label, self._plain(text)))

    def _short(self, path: str) -> str:
        return path.replace(self.home + "/", "~/")

    @staticmethod
    def _files(folder: str, suffix: str) -> list[str]:
        try:
            return [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.endswith(suffix)]
        except OSError:
            return []

    @staticmethod
    def _text(path: str) -> str:
        try:
            if not stat.S_ISREG(os.stat(path).st_mode) or os.path.getsize(path) > _TEXT_MAX:
                return ""
            with open(path, encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    def _plain(self, text: str) -> str:
        for short in ("${HOME}", "$HOME", "~"):
            text = text.replace(short + "/", self.home + "/")
        return text.casefold()

    def _job(self, path: str) -> None:
        """The words of a job, and of the scripts it starts (they often `cd` into a project)."""
        label = f"job {os.path.basename(path).removesuffix('.plist')}"
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except OSError:
            return
        try:
            # Comments may hold "--", which the parser refuses.
            words = list(_strings(plistlib.loads(re.sub(rb"<!--.*?-->", b"", raw, flags=re.DOTALL))))
        except Exception:  # noqa: BLE001 - any broken file is read as plain text instead
            words = [raw.decode("utf-8", "replace")]
        self.texts.append((label, self._plain("\n".join(words))))
        for word in words:
            script = self._plain_path(word)
            if script:
                self._words(script, label)

    def _plain_path(self, word: str) -> str:
        for short in ("${HOME}", "$HOME", "~"):
            if word.startswith(short + "/"):
                word = self.home + word[len(short):]
        return word if word.startswith("/") else ""

    def of(self, path: str) -> str:
        """What names this folder or something in it, or an empty text."""
        for form in dict.fromkeys((os.path.normpath(path), os.path.realpath(path))):
            low = form.casefold()
            # Scripts write the home folder in many ways, so its part of the path is not asked for.
            named = low.removeprefix(self.home.casefold() + "/")
            named = named if "/" in named else low
            pattern = re.compile(r"(?<![\w.\-])" + re.escape(named) + r"(?![\w.\-])")
            for label, text in self.texts:
                if named in text and pattern.search(text):
                    return label
            for link, target in self.links:
                if target == low or target.startswith(low + "/"):
                    return self._short(link)
        return ""


def _settings_below(top: str, deep: int = 4) -> Iterator[str]:
    """The small text files of a program's folder that may name other folders; no logs."""
    if not os.path.isdir(top):
        yield top
        return
    for folder, dirs, files in os.walk(top):
        level = folder[len(top):].count("/")
        dirs[:] = sorted(d for d in dirs if d not in _NO_LOOK | {".git", "logs"} and level < deep - 1)
        yield from (os.path.join(folder, name) for name in sorted(files) if name.endswith(_SETTINGS))


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield from _strings(key)
            yield from _strings(inner)
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from _strings(inner)


# -- one repository ----------------------------------------------------------------------------


@dataclass
class _Origin:
    """Object names the origin holds right now; ``ok`` is False when it gave no answer."""

    ok: bool = False
    commits: frozenset[str] = frozenset()
    tags: dict[str, str] = field(default_factory=dict)


class CloneScan:
    """Looks at every clone below the roots; `run` gives the rows."""

    def __init__(
        self, ctx: Any, *, never: Any = None, refused: Callable[[str], bool] | None = None,
        keep_remotes: Sequence[str] = (), only_repos: Sequence[str] = (), owners: Sequence[str] = (),
        active_days: float = 7.0, users: Users | None = None,
    ) -> None:
        self.ctx = ctx
        self.never = never
        self.refused = refused if refused is not None else (lambda path: False)
        self.only_repos = tuple(os.path.abspath(os.path.expanduser(path)) for path in only_repos)
        self.keep_remotes = tuple("/" + name.casefold().strip("/") for name in keep_remotes)
        self.owners = {name.casefold() for name in owners}
        self.active_days = active_days
        self.users = users if users is not None else Users(ctx.home, runner=ctx.runner)
        self._origins: dict[str, _Origin] = {}
        self._done: set[str] = set()
        self._lenders: dict[str, str] = {}

    # git -------------------------------------------------------------------------------------

    def _git(self, repo: str, *args: str, timeout: float = GIT_TIMEOUT) -> Any:
        return self.ctx.runner.run(["git", "-C", repo, *args], timeout=timeout)

    def _new_commits(self, repo: str, tips: Sequence[str], known: Sequence[str]) -> set[str] | None:
        """Commits reachable from tips and from none of the known ones (those git has here)."""
        if not tips:
            return set()
        got = self._git(repo, "rev-list", "--ignore-missing", *tips, "--not", *known)
        return set(got.stdout.split()) if got.ok else None

    def _here(self, repo: str, oids: Iterable[str]) -> list[str] | None:
        """Those of the commits that this clone has."""
        names, found = sorted(set(oids)), []
        for start in range(0, len(names), _ARGS_AT_ONCE):
            got = self._git(repo, "rev-list", "--ignore-missing", "--no-walk", *names[start:start + _ARGS_AT_ONCE])
            if not got.ok:
                return None
            found += got.stdout.split()
        return found

    def _origin(self, repo: str, name: str, url: str) -> _Origin:
        known = self._origins.get(url)
        if known is not None:
            return known
        got = self._git(repo, "ls-remote", name, timeout=REMOTE_TIMEOUT)
        commits, tags = set(), {}
        if got.ok:
            for line in got.stdout.splitlines():
                oid, _, ref = line.partition("\t")
                if not _HEX_RE.match(oid):
                    continue
                if ref.startswith("refs/tags/"):
                    if ref.endswith("^{}"):
                        commits.add(oid)
                    else:
                        tags[ref] = oid
                        commits.add(oid)
                elif ref.startswith("refs/heads/") or (ref.startswith("refs/pull/") and ref.endswith("/head")):
                    commits.add(oid)
        # An empty answer is an empty repository; that is an answer too.
        self._origins[url] = _Origin(got.ok, frozenset(commits), tags)
        return self._origins[url]

    # rows ------------------------------------------------------------------------------------

    def run(self) -> list[Row]:
        """Every clone, checkout, loose folder and file that is only here, with its reasons."""
        repos, loose = discover(self.ctx, self.only_repos)
        rows: list[Row] = []
        queue = list(repos)
        while queue:
            path = queue.pop(0)
            made, inner = self._repository(path)
            rows += made
            queue += inner
        rows += [row for path in loose for row in self._loose(path)]
        self._relations(rows)
        return rows

    def _listed(self, path: str) -> bool:
        """On the owner's list of what is never touched, or protected in the settings."""
        for listed in (self.never, self.ctx.exclude):
            if listed and (listed.matches(path) or listed.reaches_into(path)):
                return True
        # In one spelling per name, as a Mac finds the folder under any case and Unicode form.
        real = same_name_key(os.path.realpath(path)) + "/"
        for item in self.ctx.machine.protected:
            other = same_name_key(os.path.realpath(item)) + "/"
            if real.startswith(other) or other.startswith(real):
                return True
        return False

    def _wishes(self, row: Row) -> bool:
        """Note what the owner said about this folder before; True when it is never touched."""
        if self.refused(row.path) or self.refused(os.path.realpath(row.path)):
            row.add("refused")
        if self._listed(row.path) or ("/" + row.remote.casefold()).endswith(self.keep_remotes):
            row.add("listed")
        return any(code in {"refused", "listed"} for code, _ in row.reasons)

    def _late(self) -> bool:
        return self.ctx.deadline is not None and _monotonic() >= self.ctx.deadline

    def _repository(self, path: str) -> tuple[list[Row], list[str]]:
        where = self._git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
        common = where.stdout.strip("\n")
        if not where.ok or not os.path.isabs(common):
            row = Row("clone", path)
            row.add("git", where.reason or "no answer")
            return [row], []
        common = os.path.realpath(common)
        if common in self._done:
            return [], []
        self._done.add(common)
        listing = self._git(path, "worktree", "list", "--porcelain")
        trees = parse_worktree_porcelain(listing.stdout) if listing.ok else []
        if not trees:
            row = Row("clone", path)
            row.add("git", listing.reason or "no worktree list")
            return [row], []
        main = Row("bare" if trees[0].bare else "clone", os.path.normpath(os.fspath(trees[0].path)))
        rows, inner = [main], []
        if self._late():
            main.add("time")
            return rows, []
        basis = self._shared_facts(main, common, trees)
        for index, tree in enumerate(trees):
            row = main if index == 0 else Row(
                "checkout", os.path.normpath(os.fspath(tree.path)), remote=main.remote, ours=main.ours,
                parent=main.path,
            )
            if index:
                rows.append(row)
            data = self._checkout_facts(row, tree, basis, {os.path.realpath(t.path) for t in trees})
            rows += data[0]
            inner += data[1]
        main.checkouts = len(trees) - 1
        return rows, inner

    def _shared_facts(self, row: Row, common: str, trees: list[RawWorktree]) -> tuple[Any, ...]:
        """What the whole repository has: refs, stash, origin. Returns what counts as pushed."""
        repo = row.path if os.path.isdir(row.path) else common
        try:
            config = Path(common, "config").read_text(encoding="utf-8", errors="replace")
        except OSError:
            config = ""
        names = re.findall(r'^\s*\[remote "([^"]+)"\]', config, flags=re.MULTILINE)
        name = "origin" if "origin" in names else names[0] if names else ""
        origin = _Origin()
        if name:
            url = self._git(repo, "ls-remote", "--get-url", name).stdout.strip()
            # As written: git may be told to replace the start of an address.
            part = re.split(r"^\s*\[", config.partition(f'[remote "{name}"]')[2], maxsplit=1, flags=re.MULTILINE)[0]
            written = re.search(r"^\s*url\s*=\s*(\S+)", part, flags=re.MULTILINE | re.IGNORECASE)
            row.remote = remote_name(written[1] if written else url)
            if row.remote.startswith("local:"):
                row.add("local-origin")
            parts = row.remote.split("/")
            if self.owners:
                row.ours = "yes" if len(parts) > 2 and parts[1].casefold() in self.owners else "no"
            origin = self._origin(repo, name, url)
            if not origin.ok:
                row.add("origin?")
        else:
            row.add("no-origin")

        refs = self._git(repo, "for-each-ref", "--format=%(objectname) %(refname)")
        if not refs.ok:
            row.add("git", refs.reason)
        mine: dict[str, str] = {}
        tracked: list[str] = []
        for line in refs.stdout.splitlines():
            oid, _, ref = line.partition(" ")
            if ref.startswith("refs/remotes/"):
                tracked.append(oid)
            elif ref != "refs/stash":
                mine[ref] = oid
        # Asking a partial clone about a commit it does not have could make git download it.
        partial = re.search(r"^\s*(promisor|partialclone)\s*=", config, flags=re.MULTILINE | re.IGNORECASE)
        asked = origin.commits & {*tracked, *mine.values()} if partial else origin.commits
        live = self._here(repo, asked)
        if live is None:
            row.add("git", "rev-list failed")
            live = []
        basis = (live, tracked)
        self._only_here(row, repo, mine, basis, origin.ok)
        if origin.ok:
            row.tags = sum(
                1 for ref, oid in mine.items() if ref.startswith("refs/tags/") and origin.tags.get(ref) != oid
            )
            if row.tags:
                row.add("tags", row.tags)
        self._stores(row, common)
        return (origin.ok, *basis)

    def _only_here(self, row: Row, repo: str, mine: dict[str, str], basis: tuple[list[str], list[str]],
                   answered: bool) -> None:
        live, tracked = basis
        tips = sorted(set(mine.values()))
        beyond = self._new_commits(repo, tips, live)
        own = self._new_commits(repo, tips, [*live, *tracked]) if beyond else beyond
        if beyond is None or own is None:
            row.add("git", "rev-list failed")
            return
        if beyond and not own and answered:
            # Known from the last fetch, but not among the tips the origin has now.
            row.add("moved")
        if own:
            row.unpushed = len(own)
            row.add("commits", len(own))
            others = 0
            for ref, oid in mine.items():
                if oid in own and ref.startswith("refs/heads/"):
                    row.branches += 1
                elif oid in own and not ref.startswith("refs/tags/"):
                    others += 1
            if others:
                row.add("refs", others)
        old = self._git(repo, "rev-list", "--ignore-missing", "--reflog", "--not", *live, *tracked, *tips)
        if old.ok and old.stdout.strip():
            row.add("old-commits", len(old.stdout.split()))

    def _stores(self, row: Row, common: str) -> None:
        """What lies in the .git folder itself."""
        try:
            with open(os.path.join(common, "logs", "refs", "stash"), "rb") as handle:
                row.stash = sum(1 for _ in handle)
        except FileNotFoundError:
            row.stash = int(os.path.exists(os.path.join(common, "refs", "stash")))
        except OSError as exc:
            row.add("git", exc.strerror)
        if row.stash:
            row.add("stash", row.stash)
        if os.path.isdir(os.path.join(common, "modules")) and os.listdir(os.path.join(common, "modules")):
            row.add("submodule")
        if os.path.isdir(os.path.join(common, "lfs", "objects")):
            row.add("lfs")
        try:
            with open(os.path.join(common, "objects", "info", "alternates"), encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        lender = os.path.realpath(os.path.join(common, "objects", line.strip()))
                        self._lenders[lender] = row.path
        except OSError:
            pass
        row.head = common

    def _checkout_facts(
        self, row: Row, tree: RawWorktree, basis: tuple[Any, ...], known: set[str]
    ) -> tuple[list[Row], list[str]]:
        """Changed files, ignored files, users and age of one working tree."""
        ok, live, tracked = basis
        path = row.path
        row.branch = (tree.branch_ref or "").removeprefix("refs/heads/") or ("" if tree.bare else "(detached)")
        self._wishes(row)
        if self._late():
            row.add("time")
            return [], []
        if not os.path.isdir(path):
            row.add("missing")
            return [], []
        used = self.ctx.inuse.check(path, scope=path)
        if used.in_use:
            row.add("process")
        elif used.unsure:
            row.add("process?")
        name = self.users.of(path)
        if name:
            row.add("job", name)
        if tree.locked:
            row.add("locked")
        if tree.bare:
            return [], []
        if row.kind == "checkout" and ok and tree.head_sha:
            beyond = self._new_commits(path, [tree.head_sha], live)
            own = self._new_commits(path, [tree.head_sha], [*live, *tracked])
            if beyond is None or own is None:
                row.add("git", "rev-list failed")
            elif beyond:
                row.unpushed = len(own)
                row.add("commits", len(own)) if own else row.add("moved")
        elif row.kind == "checkout" and not ok:
            row.add("origin?" if row.remote else "no-origin")
        return self._files(row, known)

    def _files(self, row: Row, known: set[str]) -> tuple[list[Row], list[str]]:
        path = row.path
        times: list[float] = []
        git_dir = self._git(path, "rev-parse", "--absolute-git-dir").stdout.strip("\n")
        if git_dir:
            if any(os.path.lexists(os.path.join(git_dir, name)) for name in _STATES):
                row.add("under-way")
            times += _mtime(os.path.join(git_dir, "logs", "HEAD"))
        status = self._git(path, "status", "--porcelain", "--ignored=matching", "--untracked-files=normal",
                           "--ignore-submodules=none", "-z")
        if not status.ok:
            row.add("git", status.reason)
            return [], []
        hidden = _hidden_from_status(Path(path), self.ctx, os.path.realpath(path))
        if hidden and hidden.startswith("unsure"):
            row.add("git", hidden.removeprefix("unsure: "))
        elif hidden:
            row.add("submodule" if "submodule" in hidden else "hidden")
        data: list[Row] = []
        inner: list[str] = []
        others = files = logs = 0
        for xy, raw in _parse_status_z(status.stdout):
            full = os.path.join(path, raw.rstrip("/"))
            if xy not in ("??", "!!"):
                row.changed += 1
                times += _mtime(full)
                continue
            if os.path.basename(full) in _JUNK or os.path.realpath(full) in known:
                continue
            is_dir = os.path.isdir(full) and not os.path.islink(full)
            if xy == "!!" and (
                _TOOL_CACHES & set(raw.split("/")) or raw.endswith((".pyc", ".tsbuildinfo", ".egg-info/"))
            ):
                continue
            if xy == "!!" and not is_dir and raw.endswith(".log"):
                logs += 1
                continue
            if xy == "!!" and _is_rebuildable_ignored(
                Path(path), Path(full), raw.rstrip("/"), is_dir, self.ctx.rules, None
            ):
                continue
            entry, found = self._only_file(full, path, known)
            inner += found
            for code, what in entry.reasons:
                if REASONS[code][0] == KEEP:
                    row.add(code, what)
            if entry.files == 0:
                continue    # empty, or it holds only repositories, which have their own rows
            row.secrets += entry.secrets
            files += entry.data_files
            if xy == "??":
                row.untracked += 1
                times += _mtime(full)
            elif not entry.secrets and not entry.data_files:
                others += 1
            if entry.secrets or entry.data_files or xy == "!!":
                row.data_bytes += entry.bytes or 0
                data.append(entry)
        for code, value in (("changed", row.changed), ("untracked", row.untracked), ("secret", row.secrets),
                            ("data", files), ("ignored", others),
                            ("logs", logs)):
            if value:
                row.add(code, value)
        if inner:
            row.add("inner")
        times += self._commit_time(path)
        row.last_work = max(times, default=None)
        if row.last_work is not None:
            age = (self.ctx.now - row.last_work) / DAY
            if age < self.active_days:
                row.add("recent", max(0, int(age)))
        if len(data) > LOCAL_ROWS_MAX:
            row.add("many", len(data))
        data.sort(key=lambda one: (one.kind != "secret", -(one.bytes or 0)))
        return data[:LOCAL_ROWS_MAX], inner

    def _commit_time(self, path: str) -> list[float]:
        got = self._git(path, "log", "-1", "--format=%ct")
        return [float(got.stdout)] if got.ok and got.stdout.strip().isdigit() else []

    def _only_file(self, full: str, parent: str, known: set[str]) -> tuple[Row, list[str]]:
        """A file or folder git does not have: size, keys, data files, repositories inside.

        A repository inside has a row of its own, so it is not counted here.
        """
        entry = Row("local", full, parent=parent, bytes=0)
        inner: list[str] = []
        size: int | None = 0
        stack = [full]
        while stack:
            path = stack.pop()
            name = os.path.basename(path)
            try:
                found = os.lstat(path)
                is_dir = stat.S_ISDIR(found.st_mode)
                names = sorted(os.listdir(path)) if is_dir else []
            except OSError as exc:
                entry.add("git", f"cannot read {name}: {exc.strerror}")
                continue
            if is_dir and (".git" in names or _is_bare(set(names))):
                if os.path.realpath(path) not in known:
                    inner.append(path)
                continue
            if is_secret_name(name):
                entry.secrets += 1
                entry.files += 1
            if is_dir:
                stack += [os.path.join(path, one) for one in names if one not in _JUNK]
            else:
                entry.files += 1
                size = (size or 0) + found.st_blocks * 512
                entry.data_files += name.casefold().endswith(_DATA_SUFFIXES)
            if entry.files % 512 == 0 and self._late():
                entry.add("time")
                size = None
                break
        entry.bytes = size
        entry.kind = "secret" if entry.secrets else "data" if entry.data_files else "local"
        if entry.secrets:
            entry.add("secret", entry.secrets)
        if entry.data_files:
            entry.add("data", entry.data_files)
        if not entry.secrets and not entry.data_files:
            entry.add("ignored", 1)
        return entry, inner

    def _loose(self, path: str) -> list[Row]:
        """Something below a root that is in no repository."""
        name = os.path.basename(path)
        is_dir = os.path.isdir(path)
        if name in _JUNK:
            return []
        row = Row("folder" if is_dir else "file", path)
        if self._wishes(row):
            return [row]
        if not may_enter(path, self.ctx):
            row.add("listed")
            return [row]
        entry, _ = self._only_file(path, os.path.dirname(path), set())
        row.bytes, row.secrets, row.data_files = entry.bytes, entry.secrets, entry.data_files
        row.reasons = [one for one in entry.reasons if one[0] != "ignored"]
        row.add("folder" if entry.files else "empty")
        used = self.ctx.inuse.check(path, scope=path)
        if used.in_use or used.unsure:
            row.add("process" if used.in_use else "process?")
        user = self.users.of(path)
        if user:
            row.add("job", user)
        return [row]

    def _relations(self, rows: list[Row]) -> None:
        """What one row means for another: checkouts, borrowed objects, copies of one origin."""
        copies: dict[str, int] = {}
        for row in rows:
            if row.kind in {"clone", "bare"} and row.remote:
                copies[row.remote] = copies.get(row.remote, 0) + 1
        by_path = {row.path: row for row in rows if row.kind not in LOCAL_KINDS}
        for row in rows:
            if row.kind in {"clone", "bare"}:
                row.copies = copies.get(row.remote, 0)
                if row.head and os.path.realpath(os.path.join(row.head, "objects")) in self._lenders:
                    row.add("lends")
                if row.checkouts:
                    row.add("checkouts")
            own_work = row.unpushed or row.changed or row.untracked or row.stash
            if row.kind not in LOCAL_KINDS and row.ours == "no" and own_work:
                row.add("not-ours")
            if row.kind in {"clone", "bare", "checkout"} and not row.reasons:
                row.add("all-there")
        # A clone cannot go before what hangs on it, or lies in it.
        changed = True
        while changed:
            changed = False
            for row in rows:
                if row.kind in LOCAL_KINDS:
                    continue
                for other in (by_path.get(row.parent), _holder(row, by_path)):
                    if other is not None and other is not row and _ORDER[row.suggestion] > _ORDER[other.suggestion]:
                        other.add(_HANGS[row.suggestion], os.path.basename(row.path))
                        changed = True

    def measure_sizes(self, rows: list[Row]) -> None:
        """Sizes, first of what could go. Where time ends, the size stays unknown."""
        for row in sorted(rows, key=lambda one: _ORDER[one.suggestion]):
            if row.bytes is None and os.path.isdir(row.path) and not self._late():
                size = measure([row.path], deadline=self.ctx.deadline)
                row.bytes = size.total if size.complete or not size.stopped_at else None


def _holder(row: Row, by_path: dict[str, Row]) -> Row | None:
    """The clone whose folder this one lies in."""
    folder = os.path.dirname(row.path)
    while len(folder) > 1:
        if folder in by_path:
            return by_path[folder]
        folder = os.path.dirname(folder)
    return None


def _mtime(path: str) -> list[float]:
    try:
        return [os.lstat(path).st_mtime]
    except OSError:
        return []


__all__ = ["ASK", "KEEP", "NOW", "PUSH", "REASONS", "CloneScan", "Row", "Users", "discover", "may_enter", "remote_name"]
