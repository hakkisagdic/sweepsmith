"""Machine-level and per-repository configuration loaders."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import math
import os
from pathlib import Path, PurePosixPath
import re
import tomllib
from typing import Any

from sweepsmith.run import DEFAULT_TIMEOUT_SECONDS


DEFAULT_HOT_HOURS = 3.0
DEFAULT_WARM_DAYS = 3.0
DEFAULT_IDLE_DAYS = 14.0
DEFAULT_LSOF_TIMEOUT_SECONDS = DEFAULT_TIMEOUT_SECONDS
MIN_LSOF_TIMEOUT_SECONDS = 1.0
MAX_LSOF_TIMEOUT_SECONDS = 600.0
DEFAULT_COMMAND_TIMEOUT_SECONDS = DEFAULT_TIMEOUT_SECONDS

ALLOWED_MACHINE_KEYS = frozenset(
    {
        "roots",
        "protected",
        "report_only",
        "worktree_roots",
        "hot_hours",
        "warm_days",
        "idle_days",
        "temp_prefixes",
        "sessions",
        "review_skip",
        "alarm_gb",
        "trash_advice_gb",
        "notify_cmd",
        "ledger_mirror",
        "purge_enabled",
        "exclude_file",
        "factory_artifact_roots",
        "backup_roots",
        "backup_exclude",
        "lsof_timeout_seconds",
        "command_timeout_seconds",
        "never_suggest",
        "suggest_handled",
        "suggest_inventories",
        "suggest_inventory_kinds",
        "suggest_low_gain_gb",
        "suggest_valid_days",
        "suggest_language",
        "mole_preview",
        "trash_cmd",
    }
)
SUGGEST_LANGUAGES = ("en", "tr")
ALLOWED_REPO_KEYS = frozenset({"keep", "outputs", "tmp_prefix", "owner"})


@dataclass(frozen=True)
class MachineConfig:
    """Per-machine configuration loaded from ~/.config/sweepsmith/machine.toml."""

    roots: tuple[Path, ...] = ()
    protected: tuple[Path, ...] = ()
    report_only: tuple[str, ...] = ()
    worktree_roots: tuple[Path, ...] = ()
    hot_hours: float = DEFAULT_HOT_HOURS
    warm_days: float = DEFAULT_WARM_DAYS
    idle_days: float = DEFAULT_IDLE_DAYS
    temp_prefixes: dict[str, str] = field(default_factory=dict)
    sessions: tuple[str, ...] = ()
    review_skip: tuple[str, ...] = ()
    alarm_gb: float = 60.0
    trash_advice_gb: float = 20.0
    notify_cmd: tuple[str, ...] = ()
    ledger_mirror: Path | None = None
    purge_enabled: bool = False
    exclude_file: Path | None = None
    factory_artifact_roots: tuple[Path, ...] = ()
    backup_roots: tuple[Path, ...] = ()
    backup_exclude: tuple[Path, ...] = ()
    lsof_timeout_seconds: float = DEFAULT_LSOF_TIMEOUT_SECONDS
    command_timeout_seconds: float = DEFAULT_COMMAND_TIMEOUT_SECONDS
    never_suggest: tuple[str, ...] = ()
    suggest_handled: tuple[Path, ...] = ()
    suggest_inventories: tuple[Path, ...] = ()
    suggest_inventory_kinds: dict[str, str] = field(default_factory=dict)
    suggest_low_gain_gb: float = 1.0
    suggest_valid_days: float = 7.0
    suggest_language: str = "en"
    mole_preview: bool = False
    trash_cmd: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepoConfig:
    """Repository-local configuration loaded from .sweepsmith.toml."""

    repo_root: Path
    keep: tuple[str, ...] = ()
    outputs: tuple[str, ...] = ()
    tmp_prefix: str | None = None
    tmp_prefixes: tuple[str, ...] = ()
    owner: str | None = None


def default_machine_config_path(home: Path | None = None) -> Path:
    """Return default path to machine.toml relative to home."""
    base = home if home is not None else Path.home()
    return base / ".config" / "sweepsmith" / "machine.toml"


def _expand_user_path(raw: str, home: Path) -> Path:
    if raw == "~":
        return Path(os.path.normpath(str(home)))
    if raw.startswith("~/"):
        return Path(os.path.normpath(str(home / raw[2:])))
    return Path(os.path.normpath(raw))


def _record_warning(warnings: list[str] | None, message: str) -> None:
    if warnings is not None:
        warnings.append(message)


def _parse_non_negative_machine_float(
    data: dict[str, Any],
    *,
    field_name: str,
    default: float,
    cfg_path: Path,
    warnings: list[str] | None,
) -> float:
    if field_name not in data:
        return default
    raw_val = data[field_name]
    if (
        not isinstance(raw_val, bool)
        and isinstance(raw_val, (int, float))
        and math.isfinite(float(raw_val))
        and float(raw_val) >= 0
    ):
        return float(raw_val)
    _record_warning(
        warnings,
        f"machine config {cfg_path}: invalid {field_name}, using {default:g}",
    )
    return default


def _parse_time_limit(
    data: dict[str, Any],
    key: str,
    default: float,
    cfg_path: Path,
    warnings: list[str] | None,
) -> float:
    if key not in data:
        return default
    raw = data[key]
    if (
        not isinstance(raw, bool)
        and isinstance(raw, (int, float))
        and MIN_LSOF_TIMEOUT_SECONDS <= raw <= MAX_LSOF_TIMEOUT_SECONDS
    ):
        return float(raw)
    _record_warning(
        warnings,
        f"machine config {cfg_path}: {key} must be a number from "
        f"{MIN_LSOF_TIMEOUT_SECONDS:g} to {MAX_LSOF_TIMEOUT_SECONDS:g}, using {default:g}",
    )
    return default


def load_machine_config(
    path: Path | None = None,
    *,
    home: Path | None = None,
    warnings: list[str] | None = None,
    warn_missing: bool = False,
) -> MachineConfig:
    """Load and validate machine.toml; falls back safely on errors."""
    base_home = home if home is not None else Path.home()
    cfg_path = path if path is not None else default_machine_config_path(base_home)

    if not cfg_path.exists():
        if warn_missing:
            _record_warning(warnings, f"machine config not found: {cfg_path}")
        return MachineConfig()

    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        data = tomllib.loads(raw_text)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        _record_warning(warnings, f"failed to load machine config {cfg_path}: {exc}")
        return MachineConfig()

    if not isinstance(data, dict):
        _record_warning(warnings, f"machine config {cfg_path} must be a TOML table")
        return MachineConfig()

    unknown = sorted(set(data.keys()) - ALLOWED_MACHINE_KEYS)
    if unknown:
        _record_warning(
            warnings,
            f"machine config {cfg_path}: ignoring unknown key(s): {', '.join(unknown)}",
        )

    roots = _parse_path_list(
        data.get("roots"), base_home=base_home, field_name="roots", cfg_path=cfg_path, warnings=warnings
    )
    protected = _parse_path_list(
        data.get("protected"),
        base_home=base_home,
        field_name="protected",
        cfg_path=cfg_path,
        warnings=warnings,
    )
    report_only = _parse_glob_path_list(
        data.get("report_only"),
        base_home=base_home,
        field_name="report_only",
        cfg_path=cfg_path,
        warnings=warnings,
    )
    worktree_roots = _parse_path_list(
        data.get("worktree_roots"),
        base_home=base_home,
        field_name="worktree_roots",
        cfg_path=cfg_path,
        warnings=warnings,
    )

    factory_artifact_roots = _parse_path_list(
        data.get("factory_artifact_roots"),
        base_home=base_home,
        field_name="factory_artifact_roots",
        cfg_path=cfg_path,
        warnings=warnings,
    )

    backup_roots = _parse_path_list(
        data.get("backup_roots"),
        base_home=base_home,
        field_name="backup_roots",
        cfg_path=cfg_path,
        warnings=warnings,
    )
    backup_exclude = _parse_path_list(
        data.get("backup_exclude"),
        base_home=base_home,
        field_name="backup_exclude",
        cfg_path=cfg_path,
        warnings=warnings,
    )

    hot_hours = _parse_non_negative_machine_float(
        data,
        field_name="hot_hours",
        default=DEFAULT_HOT_HOURS,
        cfg_path=cfg_path,
        warnings=warnings,
    )
    warm_days = _parse_non_negative_machine_float(
        data,
        field_name="warm_days",
        default=DEFAULT_WARM_DAYS,
        cfg_path=cfg_path,
        warnings=warnings,
    )
    idle_days = _parse_non_negative_machine_float(
        data,
        field_name="idle_days",
        default=DEFAULT_IDLE_DAYS,
        cfg_path=cfg_path,
        warnings=warnings,
    )

    temp_prefixes: dict[str, str] = {}
    raw_prefixes = data.get("temp_prefixes", {})
    if isinstance(raw_prefixes, dict):
        for pat, owner in raw_prefixes.items():
            if isinstance(pat, str) and pat and isinstance(owner, str) and owner:
                temp_prefixes[pat] = owner
            else:
                _record_warning(
                    warnings,
                    f"machine config {cfg_path}: invalid temp_prefixes entry {pat!r}",
                )
    elif "temp_prefixes" in data:
        _record_warning(warnings, f"machine config {cfg_path}: temp_prefixes must be a table")

    sessions: tuple[str, ...] = ()
    if "sessions" in data:
        raw_sessions = data["sessions"]
        if isinstance(raw_sessions, list) and all(isinstance(s, str) and s for s in raw_sessions):
            sessions = tuple(raw_sessions)
        else:
            _record_warning(warnings, f"machine config {cfg_path}: sessions must be a list of strings")

    review_skip: tuple[str, ...] = ()
    if "review_skip" in data:
        raw_review_skip = data["review_skip"]
        if isinstance(raw_review_skip, list) and all(
            isinstance(s, str) and bool(s.strip().rstrip("/")) for s in raw_review_skip
        ):
            review_skip = tuple(s.strip().rstrip("/") for s in raw_review_skip)
        else:
            _record_warning(
                warnings,
                f"machine config {cfg_path}: review_skip must be a list of strings",
            )

    alarm_gb = 60.0
    if "alarm_gb" in data:
        raw_alarm = data["alarm_gb"]
        if (
            not isinstance(raw_alarm, bool)
            and isinstance(raw_alarm, (int, float))
            and math.isfinite(float(raw_alarm))
            and float(raw_alarm) > 0
        ):
            alarm_gb = float(raw_alarm)
        else:
            _record_warning(warnings, f"machine config {cfg_path}: invalid alarm_gb, using 60.0")

    trash_advice_gb = 20.0
    if "trash_advice_gb" in data:
        raw_trash = data["trash_advice_gb"]
        if (
            not isinstance(raw_trash, bool)
            and isinstance(raw_trash, (int, float))
            and math.isfinite(float(raw_trash))
            and float(raw_trash) >= 0
        ):
            trash_advice_gb = float(raw_trash)
        else:
            _record_warning(
                warnings,
                f"machine config {cfg_path}: invalid trash_advice_gb, using 20.0",
            )

    notify_cmd: tuple[str, ...] = ()
    if "notify_cmd" in data:
        raw_cmd = data["notify_cmd"]
        if isinstance(raw_cmd, str) and raw_cmd.strip():
            notify_cmd = (raw_cmd.strip(),)
        elif isinstance(raw_cmd, list) and raw_cmd and all(isinstance(c, str) and c for c in raw_cmd):
            notify_cmd = tuple(raw_cmd)
        else:
            _record_warning(warnings, f"machine config {cfg_path}: invalid notify_cmd")

    ledger_mirror: Path | None = None
    if "ledger_mirror" in data:
        raw_mirror = data["ledger_mirror"]
        if isinstance(raw_mirror, str) and raw_mirror.strip():
            ledger_mirror = _expand_user_path(raw_mirror.strip(), base_home)
        else:
            _record_warning(warnings, f"machine config {cfg_path}: invalid ledger_mirror")

    purge_enabled = False
    if "purge_enabled" in data:
        raw_purge = data["purge_enabled"]
        if isinstance(raw_purge, bool):
            purge_enabled = raw_purge
        else:
            _record_warning(
                warnings,
                f"machine config {cfg_path}: invalid purge_enabled, using false",
            )

    exclude_file: Path | None = None
    if "exclude_file" in data:
        raw_exclude = data["exclude_file"]
        if isinstance(raw_exclude, str) and raw_exclude.strip():
            exclude_file = _expand_user_path(raw_exclude.strip(), base_home)
        else:
            _record_warning(warnings, f"machine config {cfg_path}: invalid exclude_file")

    lsof_timeout_seconds = _parse_time_limit(
        data, "lsof_timeout_seconds", DEFAULT_LSOF_TIMEOUT_SECONDS, cfg_path, warnings
    )
    command_timeout_seconds = _parse_time_limit(
        data, "command_timeout_seconds", DEFAULT_COMMAND_TIMEOUT_SECONDS, cfg_path, warnings
    )

    suggest = _parse_suggest_keys(data, base_home, cfg_path, warnings)

    return MachineConfig(
        roots=roots,
        protected=protected,
        report_only=report_only,
        worktree_roots=worktree_roots,
        hot_hours=hot_hours,
        warm_days=warm_days,
        idle_days=idle_days,
        temp_prefixes=temp_prefixes,
        sessions=sessions,
        review_skip=review_skip,
        alarm_gb=alarm_gb,
        trash_advice_gb=trash_advice_gb,
        notify_cmd=notify_cmd,
        ledger_mirror=ledger_mirror,
        purge_enabled=purge_enabled,
        exclude_file=exclude_file,
        factory_artifact_roots=factory_artifact_roots,
        backup_roots=backup_roots,
        backup_exclude=backup_exclude,
        lsof_timeout_seconds=lsof_timeout_seconds,
        command_timeout_seconds=command_timeout_seconds,
        **suggest,
    )


def _parse_suggest_keys(
    data: dict[str, Any], base_home: Path, cfg_path: Path, warnings: list[str] | None
) -> dict[str, Any]:
    """The settings of `sweepsmith suggest` and `answer`."""

    def bad(key: str, wanted: str) -> None:
        _record_warning(warnings, f"machine config {cfg_path}: {key} must be {wanted}")

    found: dict[str, Any] = {}
    for key in ("suggest_handled", "suggest_inventories"):
        found[key] = _parse_path_list(
            data.get(key), base_home=base_home, field_name=key, cfg_path=cfg_path, warnings=warnings
        )
    never = data.get("never_suggest", [])
    if isinstance(never, list) and all(isinstance(v, str) and v.strip() for v in never):
        found["never_suggest"] = tuple(v.strip() for v in never)
    else:
        bad("never_suggest", "a list of names or paths")
    kinds = data.get("suggest_inventory_kinds", {})
    if isinstance(kinds, dict) and all(isinstance(v, str) and v for v in kinds.values()):
        found["suggest_inventory_kinds"] = dict(kinds)
    else:
        bad("suggest_inventory_kinds", "a table of kind names")
    for key in ("suggest_low_gain_gb", "suggest_valid_days"):
        if key in data:
            value = data[key]
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(float(value))
                and value > 0
            ):
                found[key] = float(value)
            else:
                bad(key, "a number above 0")
    if "suggest_language" in data:
        if data["suggest_language"] in SUGGEST_LANGUAGES:
            found["suggest_language"] = data["suggest_language"]
        else:
            bad("suggest_language", "one of " + ", ".join(SUGGEST_LANGUAGES))
    if "mole_preview" in data:
        if isinstance(data["mole_preview"], bool):
            found["mole_preview"] = data["mole_preview"]
        else:
            bad("mole_preview", "true or false")
    if "trash_cmd" in data:
        command = data["trash_cmd"]
        if isinstance(command, list) and command and all(isinstance(c, str) and c for c in command):
            first = str(_expand_user_path(command[0], base_home))
            found["trash_cmd"] = (first, *command[1:])
        else:
            bad("trash_cmd", "a list: the program and its fixed arguments")
    return found


def _expand_home_relative_pattern(raw: str, home: Path) -> str:
    if raw == "~":
        return os.path.normpath(str(home))
    if raw.startswith("~/"):
        return os.path.normpath(str(home / raw[2:]))
    if raw.startswith("/"):
        return os.path.normpath(raw)
    return os.path.normpath(str(home / raw))


def _parse_glob_path_list(
    raw: Any,
    *,
    base_home: Path,
    field_name: str,
    cfg_path: Path,
    warnings: list[str] | None,
) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        _record_warning(warnings, f"machine config {cfg_path}: {field_name} must be a list of strings")
        return ()
    parsed: list[str] = []
    for item in raw:
        stripped = item.strip()
        if not stripped:
            _record_warning(warnings, f"machine config {cfg_path}: empty entry in {field_name}")
            continue
        parsed.append(_expand_home_relative_pattern(stripped, base_home))
    return tuple(parsed)


def _parse_path_list(
    raw: Any,
    *,
    base_home: Path,
    field_name: str,
    cfg_path: Path,
    warnings: list[str] | None,
) -> tuple[Path, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        _record_warning(warnings, f"machine config {cfg_path}: {field_name} must be a list of strings")
        return ()
    parsed: list[Path] = []
    for item in raw:
        stripped = item.strip()
        if not stripped:
            _record_warning(warnings, f"machine config {cfg_path}: empty entry in {field_name}")
            continue
        parsed.append(_expand_user_path(stripped, base_home))
    return tuple(parsed)


def _is_unsafe_repo_pattern(raw: str) -> bool:
    if not raw or raw != raw.strip() and not raw.strip():
        return True
    s = raw.strip()
    if s.startswith("/") or s.startswith("\\") or s.startswith("~"):
        return True
    if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
        return True
    normalized = s.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    if ".." in parts:
        return True
    return False


def _strip_leading_dot_slash(raw: str) -> str:
    s = raw.strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _validate_rel_glob_list(
    raw: Any, *, field_name: str, cfg_path: Path
) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"{cfg_path}: '{field_name}' must be a list of relative strings")
    cleaned: list[str] = []
    for item in raw:
        if _is_unsafe_repo_pattern(item):
            raise ValueError(
                f"{cfg_path}: unsafe or external path {item!r} in '{field_name}'; ignoring entire file"
            )
        normalized = _strip_leading_dot_slash(item)
        if not normalized or normalized == ".":
            raise ValueError(
                f"{cfg_path}: empty or '.' path {item!r} in '{field_name}'; ignoring entire file"
            )
        cleaned.append(normalized)
    return tuple(cleaned)


def load_repo_config(
    path: Path,
    *,
    repo_root: Path | None = None,
    warnings: list[str] | None = None,
) -> RepoConfig | None:
    """Load .sweepsmith.toml; ignores the whole file with a warning on any invalid/escaping entry."""
    root = repo_root if repo_root is not None else path.parent

    if path.is_symlink():
        _record_warning(warnings, f"ignoring symlinked repo config: {path}")
        return None
    if not path.exists():
        return None

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        _record_warning(warnings, f"ignoring unreadable/invalid repo config {path}: {exc}")
        return None

    if not isinstance(data, dict):
        _record_warning(warnings, f"ignoring repo config {path}: root must be a table")
        return None

    unknown = sorted(set(data.keys()) - ALLOWED_REPO_KEYS)
    if unknown:
        _record_warning(
            warnings,
            f"ignoring repo config {path}: unknown key(s): {', '.join(unknown)}",
        )
        return None

    try:
        keep = _validate_rel_glob_list(data.get("keep"), field_name="keep", cfg_path=path)
        outputs = _validate_rel_glob_list(data.get("outputs"), field_name="outputs", cfg_path=path)
    except ValueError as exc:
        _record_warning(warnings, str(exc))
        return None

    tmp_prefix: str | None = None
    tmp_prefixes: tuple[str, ...] = ()
    if "tmp_prefix" in data:
        raw_tp = data["tmp_prefix"]
        if isinstance(raw_tp, str):
            tp_items = [raw_tp]
            tmp_prefix = raw_tp
        elif isinstance(raw_tp, list) and all(isinstance(v, str) for v in raw_tp):
            tp_items = raw_tp
            tmp_prefix = raw_tp[0] if raw_tp else None
        else:
            _record_warning(warnings, f"ignoring repo config {path}: invalid 'tmp_prefix'")
            return None

        for tp in tp_items:
            if not tp or _is_unsafe_repo_pattern(tp) or "/" in tp or "\\" in tp:
                _record_warning(
                    warnings,
                    f"ignoring repo config {path}: unsafe tmp_prefix {tp!r}",
                )
                return None
        tmp_prefixes = tuple(tp_items)

    owner: str | None = None
    if "owner" in data:
        raw_owner = data["owner"]
        if not isinstance(raw_owner, str) or not raw_owner.strip():
            _record_warning(warnings, f"ignoring repo config {path}: 'owner' must be a non-empty string")
            return None
        owner = raw_owner.strip()

    return RepoConfig(
        repo_root=root,
        keep=keep,
        outputs=outputs,
        tmp_prefix=tmp_prefix,
        tmp_prefixes=tmp_prefixes,
        owner=owner,
    )


def _segment_to_regex(segment: str) -> str:
    parts: list[str] = []
    for ch in segment:
        if ch == "*":
            parts.append(r"[^/]*")
        elif ch == "?":
            parts.append(r"[^/]")
        else:
            parts.append(re.escape(ch))
    return "".join(parts)


@lru_cache(maxsize=512)
def _compile_glob_pattern(pattern: str) -> re.Pattern[str]:
    norm_pat = pattern.replace("\\", "/").strip("/")
    if not norm_pat:
        return re.compile(r"^$")
    segments: list[str] = []
    for seg in norm_pat.split("/"):
        if not seg:
            continue
        if seg == "**" and segments and segments[-1] == "**":
            continue
        segments.append(seg)
    regex_parts: list[str] = ["^"]
    idx = 0
    while idx < len(segments):
        seg = segments[idx]
        if seg == "**":
            if idx == len(segments) - 1:
                if idx == 0:
                    regex_parts.append(r".*")
                else:
                    regex_parts.append(r"(?:/.*)?")
            elif idx == 0:
                regex_parts.append(r"(?:.+/)?")
            else:
                regex_parts.append(r"/(?:[^/]+/)*")
        else:
            if idx > 0 and segments[idx - 1] != "**":
                regex_parts.append("/")
            regex_parts.append(_segment_to_regex(seg))
        idx += 1
    regex_parts.append("$")
    return re.compile("".join(regex_parts))


def matches_repo_glob(rel_posix: str, pattern: str) -> bool:
    """Match a repository-relative POSIX path against a repo config glob pattern."""
    norm_rel = rel_posix.replace("\\", "/").strip("/")
    norm_pat = pattern.replace("\\", "/").strip("/")
    if not norm_pat:
        return False
    compiled = _compile_glob_pattern(norm_pat)
    if compiled.match(norm_rel):
        return True
    # Also match if any ancestor directory of rel_posix matches the glob directly.
    parts = norm_rel.split("/") if norm_rel else []
    for end in range(1, len(parts)):
        ancestor = "/".join(parts[:end])
        if compiled.match(ancestor):
            return True
    return False


__all__ = [
    "ALLOWED_MACHINE_KEYS",
    "ALLOWED_REPO_KEYS",
    "DEFAULT_HOT_HOURS",
    "DEFAULT_IDLE_DAYS",
    "DEFAULT_LSOF_TIMEOUT_SECONDS",
    "DEFAULT_WARM_DAYS",
    "MAX_LSOF_TIMEOUT_SECONDS",
    "MIN_LSOF_TIMEOUT_SECONDS",
    "MachineConfig",
    "RepoConfig",
    "default_machine_config_path",
    "load_machine_config",
    "load_repo_config",
    "matches_repo_glob",
]
