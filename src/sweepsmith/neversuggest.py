"""What `sweepsmith suggest` never offers for removal, whoever proposed it.

Three groups: things whose loss cannot be undone by any tool (keys and passwords, conversations,
personal folders), the folders the tool itself needs, and whatever the owner of the machine lists
under ``never_suggest`` in machine.toml. The check looks at the path, at the folders above it and,
for a folder that no tool rebuilds, at the names inside it.
"""

from __future__ import annotations

import fnmatch
import os
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from sweepsmith.detect import normalize_fs_path
from sweepsmith.exclude import ExcludeList, same_name_key

SECRET = "holds keys or passwords"
CHAT = "holds conversations"
PERSONAL = "personal folder"
OWNER = "the owner keeps it"
OWN_FOLDER = "folder of this tool"
TOO_WIDE = "too wide a folder"
SYSTEM = "belongs to the system"

_SECRET_DIRS = frozenset(
    {
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".gcloud",
        ".kube",
        ".password-store",
        ".1password",
        "keychains",
        "gcloud",
        "1password",
        "bitwarden",
        "keepassxc",
        "secrets",
        ".secrets",
    }
)
_SECRET_NAMES = (
    ".env",
    ".env.*",
    "*.env",
    ".envrc",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".git-credentials",
    "*.pem",
    "*.key",
    "*.p8",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.ovpn",
    "*.asc",
    "*.gpg",
    "*.age",
    "*.keychain",
    "*.keychain-db",
    "*.mobileprovision",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "*credential*",
    "*secret*",
    "*password*",
    "*passwd*",
    "*recovery*code*",
    "*service*account*.json",
    "token.json",
    "tokens.json",
    "*[-_]token.json",
    "*[-_]tokens.json",
    "access[-_]token*",
    "refresh[-_]token*",
    "stored_tokens",
    "auth.json",
    "token",
    "wallet.dat",
    # Files of command line tools and browsers that hold a login under a plain name.
    ".databrickscfg",
    ".s3cfg",
    ".boto",
    ".vault-token",
    ".cloudflared",
    ".docker",
    "hosts.yml",
    "rclone.conf",
    "ngrok.yml",
    "hcloud",
    "env.production",
    "env.local",
    "login data*",
    "logins.json",
    "key3.db",
    "key4.db",
    "*api[-_ ]key*",
    "*apikey*",
    "*private[-_ ]key*",
    "*seed[-_ ]phrase*",
    "*mnemonic*",
    "*otpauth*",
    "*parola*",
    "*sifre*",
    "*anahtar*",
)
_NOT_SECRET = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.dist", "cacert.pem", "added_tokens.json"}
)

# Homes and app folders of coding agents, chat apps and mail. Named parts of a path.
_CHAT_DIRS = frozenset(
    {
        ".claude",
        ".codex",
        ".gemini",
        ".kiro",
        ".cursor",
        ".copilot",
        ".windsurf",
        ".aider",
        ".continue",
        ".opencode",
        ".antigravity",
        "antigravity",
        "antigravity-cli",
        "claude",
        "cursor",
        "windsurf",
        "kiro",
        "codex",
        "chatgpt",
        "slack",
        "discord",
        "signal",
        "telegram",
        "telegram desktop",
        "whatsapp",
        "messages",
        "mail",
    }
)
_CHAT_ID_PARTS = (
    "claude",
    "anthropic",
    "openai",
    "chatgpt",
    "cursor",
    "todesktop",
    "windsurf",
    "antigravity",
    "kiro",
    "slack",
    "discord",
    "telegram",
    "whatsapp",
    "signal",
    "mobilesms",
    "imessage",
    "skype",
    "teams",
    "outlook",
    "thunderbird",
    "viber",
    "mail",
)
# Inside a folder: names that mean stored conversations, and (parent, child) pairs.
_CHAT_INSIDE = frozenset(
    {"conversations", "transcripts", "chats", "chat-history", "chat_history", "antigravity",
     "messages.db", "chatstorage.sqlite", "sohbet", "sohbetler", "konusma", "konusmalar"}
)
_CHAT_INSIDE_FILES = (
    ".aider.chat.history*", "history.jsonl", "chat*.db", "conversations*.json*", ".claude.json*",
    "rollout-*.jsonl", "transcript*.jsonl",
)
_CHAT_PAIRS = frozenset(
    {
        (".claude", "projects"),
        (".claude", "todos"),
        (".codex", "sessions"),
        (".codex", "archived_sessions"),
        (".gemini", "tmp"),
        (".gemini", "history"),
        (".gemini", "antigravity-cli"),
        (".kiro", "sessions"),
        (".cursor", "chats"),
        (".copilot", "session-state"),
        (".opencode", "sessions"),
    }
)

_PERSONAL_HOME = (
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
    "Public",
    "Sites",
    "iCloud Drive (Archive)",
    "Library/Mobile Documents",
    "Library/CloudStorage",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari",
    "Library/Calendars",
    "Library/Reminders",
    "Library/Photos",
    "Library/Keychains",
    "Library/Accounts",
    "Library/Cookies",
    "Library/Preferences",
    "Library/Passwords",
    "Library/Application Support/AddressBook",
    "Library/Application Support/MobileSync",
    "Library/Group Containers",
    "Library/Biome",
)
# Folders that hold many unrelated things: single things inside may be offered, never the folder.
_CONTAINERS_HOME = (
    "",
    ".cache",
    ".config",
    ".local",
    ".local/share",
    ".local/state",
    ".local/bin",
    "Applications",
    "Library",
    "Library/Application Support",
    "Library/Caches",
    "Library/Containers",
    "Library/Developer",
    "Library/Developer/CoreSimulator",
    "Library/Developer/CoreSimulator/Devices",
    "Library/Developer/Xcode",
    "Library/LaunchAgents",
    "Library/Logs",
    "Library/Saved Application State",
    "Library/HTTPStorages",
    "Library/WebKit",
)
_CONTAINERS_ROOT = frozenset(
    {"/", "/Applications", "/Library", "/Users", "/Volumes", "/home", "/opt", "/private", "/root",
     "/opt/homebrew", "/usr", "/usr/local", "/var", "/tmp", "/private/tmp", "/private/var",
     "/private/var/folders", "/var/folders", "/private/var/tmp", "/var/tmp"}
)
_SYSTEM_PREFIXES = ("/System", "/bin", "/sbin", "/usr/bin", "/usr/lib", "/usr/sbin", "/etc",
                    "/private/etc", "/dev", "/cores", "/private/var/db", "/var/db", "/private/var/vm",
                    "/Library", "/.vol")
_ROOT_KEYS = frozenset(same_name_key(folder) for folder in _CONTAINERS_ROOT)
_SYSTEM_KEYS = tuple(same_name_key(folder) for folder in _SYSTEM_PREFIXES)


def _is_under(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def _plain(name: str) -> str:
    """Lower case, with Turkish letters as their plain ones however the disk spells them."""
    if name.isascii():
        return name.lower()
    low = unicodedata.normalize("NFKD", name.casefold())
    return "".join(ch for ch in low if not unicodedata.combining(ch)).replace("\u0131", "i")


def is_secret_name(name: str) -> bool:
    """True when a file or folder name looks like a key, a password store or a token."""
    low = _plain(name)
    if low in _NOT_SECRET:
        return False
    return low in _SECRET_DIRS or any(fnmatch.fnmatchcase(low, pat) for pat in _SECRET_NAMES)


def is_chat_inside(parent: str, name: str) -> bool:
    """True when an entry inside a folder looks like stored conversations."""
    low = _plain(name)
    if low in _CHAT_INSIDE or any(fnmatch.fnmatchcase(low, pat) for pat in _CHAT_INSIDE_FILES):
        return True
    above = os.path.basename(parent).casefold()
    # One file per talk: `sessions/<id>.jsonl`, or a folder named after a project's path.
    if low.endswith(".jsonl") and (above == "sessions" or above.startswith(("-users-", "-private-"))):
        return True
    return (above, low) in _CHAT_PAIRS


# What stands between the parts of an image, model, branch or command name.
_NAME_BREAK_RE = re.compile(r"""[\s/:@='"]+""")


@dataclass(frozen=True)
class NeverGuard:
    """The whole rule set for one machine."""

    home: Path
    state_dir: Path
    owner_list: ExcludeList = field(default_factory=ExcludeList)
    exclude: ExcludeList | None = None
    protected: tuple[Path, ...] = ()
    machine_config_path: Path | None = None

    def _forms(self, path: Path | str) -> tuple[str, ...]:
        """The path as written and as it is on the disk, each in one spelling per name.

        A Mac finds the same folder under any case and either Unicode form, so nothing here may
        depend on how a source or the machine file writes it.
        """
        raw = same_name_key(os.path.normpath(os.fspath(path)))
        real = same_name_key(os.path.realpath(path))
        return tuple(dict.fromkeys((raw, normalize_fs_path(raw), normalize_fs_path(real))))

    def _homes(self) -> tuple[str, ...]:
        return self._forms(self.home)

    def _rel_home(self, path: str) -> str | None:
        for home in self._homes():
            if path == home:
                return ""
            if path.startswith(home.rstrip("/") + "/"):
                return path[len(home.rstrip("/")) + 1 :]
        return None

    def _in_cache_area(self, rel: str | None, path: str) -> bool:
        """Caches are rebuilt by their app, so an app name in a cache path means nothing."""
        if rel is not None:
            low = rel.casefold()
            return low.startswith(("library/caches/", ".cache/", "library/logs/"))
        return any(part.casefold() == "x" or part.endswith(".code_sign_clone") for part in Path(path).parts)

    def reason(self, path: Path | str) -> str | None:
        """Why this path (or a folder above it) is never offered, or None."""
        text = os.fspath(path)
        if not text.startswith("/") or "\x00" in text:
            return TOO_WIDE
        for form in self._forms(text):
            found = self._reason_for(form)
            if found is not None:
                return found
        for listed in (self.owner_list, self.exclude):
            if listed and (listed.matches(text) or listed.reaches_into(text)):
                return OWNER
        return None

    def _reason_for(self, form: str) -> str | None:
        if form in _ROOT_KEYS:
            return TOO_WIDE
        rel = self._rel_home(form)
        if rel is None:
            if any(_is_under(home, form) for home in self._homes()):
                return TOO_WIDE
            if any(_is_under(form, prefix) for prefix in _SYSTEM_KEYS):
                return SYSTEM
        elif any(rel.casefold() == item.casefold() for item in _CONTAINERS_HOME):
            return TOO_WIDE

        own = [self.state_dir, self.home / ".config" / "sweepsmith"]
        if self.machine_config_path is not None:
            own.append(self.machine_config_path)
        for folder in own:
            for item in self._forms(folder):
                if _is_under(form, item) or _is_under(item, form):
                    return OWN_FOLDER
        for folder in self.protected:
            for item in self._forms(folder):
                if _is_under(form, item) or _is_under(item, form):
                    return OWNER

        if rel is not None:
            low = rel.casefold()
            for item in _PERSONAL_HOME:
                if _is_under(low, item.casefold()) or _is_under(item.casefold(), low):
                    return PERSONAL
            if low == ".trash" or low.startswith(".trash/"):
                return PERSONAL

        parts = Path(rel if rel is not None else form).parts
        in_cache = self._in_cache_area(rel, form)
        for part in parts:
            if is_secret_name(part) and not (in_cache and part != parts[-1]):
                return SECRET
        if not in_cache:
            # A plain word ("mail", "cursor") names an app only among the app folders; a project
            # may be called the same.
            app_area = rel is not None and parts[:1] and parts[0] in {"library", ".config", ".local"}
            for idx, part in enumerate(parts):
                low = part.casefold()
                if (
                    low in _CHAT_DIRS
                    and (low.startswith(".") or app_area)
                    and not self._is_agent_worktree(parts[idx:])
                ):
                    return CHAT
                if low.count(".") >= 2 and any(word in low for word in _CHAT_ID_PARTS):
                    return CHAT
        return None

    @staticmethod
    def _is_agent_worktree(rest: Iterable[str]) -> bool:
        """`<repo>/.claude/worktrees/<name>` is a checkout, not a conversation."""
        items = list(rest)
        return len(items) >= 3 and items[1] == "worktrees"

    def name_reason(self, *texts: str) -> str | None:
        """Why a thing is never offered because of what it is called, or None.

        A model or an image often has no path that tells whose it is: its name does.
        """
        words = {same_name_key(word) for text in texts for word in _NAME_BREAK_RE.split(text) if word}
        for listed in (self.owner_list, self.exclude):
            if listed is None:
                continue
            starts = tuple(same_name_key(prefix) for prefix in listed.name_prefixes)
            if words & {same_name_key(name) for name in listed.names} or any(
                word.startswith(starts) for word in words
            ):
                return OWNER
        return None

    def look_inside(self, parent: str, name: str, is_dir: bool) -> bool:
        """For `measure`: True for an entry that forbids moving the folder around it."""
        if is_secret_name(name) or is_chat_inside(parent, name):
            return True
        if name == "LocalHistory":
            # Editors of JetBrains keep every saved state of a person's files here, in a cache folder.
            return True
        for listed in (self.owner_list, self.exclude):
            if listed and listed.matches_name(name):
                return True
        return False


__all__ = [
    "CHAT",
    "OWNER",
    "OWN_FOLDER",
    "PERSONAL",
    "SECRET",
    "SYSTEM",
    "TOO_WIDE",
    "NeverGuard",
    "is_chat_inside",
    "is_secret_name",
]
