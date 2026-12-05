"""Load and validate declarative TOML scan rules."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
import math
from pathlib import Path, PurePosixPath
import tomllib
from typing import Any

from sweepsmith.model import ActionKind, ActionSpec, Cls


ALLOWED_RULE_KEYS = frozenset(
    {
        "id",
        "provider",
        "find",
        "class",
        "tier",
        "prove",
        "min_age_days",
        "min_size_mb",
        "action",
        "rebuild",
        "roots_from",
    }
)
ALLOWED_FIND_KEYS = frozenset({"name", "subpath", "type", "beside", "kind"})
ALLOWED_PROVIDERS = frozenset({"fs", "git", "docker", "models", "mole"})
ALLOWED_ENTRY_TYPES = frozenset({"dir", "file", "any"})
ALLOWED_PROOFS = frozenset(
    {"not_open", "not_symlink", "inside_root", "marker_present", "git_ignored"}
)
ALLOWED_TIERS = frozenset({"cache", "build-other-config", "deps-build"})
ALLOWED_KINDS = frozenset({"deps", "build", "caches", "temp", "scratch", "logs", "other"})
ALLOWED_ROOTS_FROM = frozenset({"factory_artifact_roots"})
DEFAULT_PROOFS: tuple[str, ...] = ("not_open", "not_symlink", "inside_root")


@dataclass(frozen=True)
class FindSpec:
    """Matching criteria for a rule."""

    names: tuple[str, ...] = ()
    subpaths: tuple[str, ...] = ()
    entry_type: str = "dir"
    beside: tuple[str, ...] = ()
    kind: str | None = None


@dataclass(frozen=True)
class Rule:
    """Validated rule loaded from TOML."""

    id: str
    provider: str
    find: FindSpec
    cls: Cls
    prove: tuple[str, ...]
    min_age_days: float
    min_size_mb: float
    action: ActionSpec
    rebuild: str = ""
    tier: str | None = None
    roots_from: str | None = None


@dataclass(frozen=True)
class RuleLoadResult:
    """Result of loading rules, containing accepted rules and validation errors."""

    rules: tuple[Rule, ...]
    errors: tuple[str, ...]


def _as_non_empty_str_tuple(
    value: Any, *, field_name: str, allow_slash: bool
) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        items = value
    else:
        raise ValueError(f"{field_name} must be a non-empty string or list of strings")

    cleaned: list[str] = []
    for item in items:
        if not item:
            raise ValueError(f"{field_name} entries must be non-empty")
        if not allow_slash and ("/" in item or "\\" in item):
            raise ValueError(f"{field_name} entry {item!r} must not contain path separators")
        if allow_slash:
            if item.startswith("/") or item.startswith("\\") or item.startswith("~"):
                raise ValueError(f"{field_name} entry {item!r} must be a relative subpath")
            posix_parts = PurePosixPath(item.replace("\\", "/")).parts
            if ".." in posix_parts:
                raise ValueError(f"{field_name} entry {item!r} must not contain '..'")
            cleaned.append(item.strip("/"))
        else:
            if item in (".", ".."):
                raise ValueError(f"{field_name} entry {item!r} is invalid")
            cleaned.append(item)
    return tuple(cleaned)


def _parse_find(raw_find: Any) -> FindSpec:
    if not isinstance(raw_find, dict):
        raise ValueError("'find' must be a table")
    unknown = sorted(set(raw_find.keys()) - ALLOWED_FIND_KEYS)
    if unknown:
        raise ValueError(f"unknown field(s) in 'find': {', '.join(unknown)}")

    names: tuple[str, ...] = ()
    subpaths: tuple[str, ...] = ()
    if "name" in raw_find:
        names = _as_non_empty_str_tuple(
            raw_find["name"], field_name="find.name", allow_slash=False
        )
    if "subpath" in raw_find:
        subpaths = _as_non_empty_str_tuple(
            raw_find["subpath"], field_name="find.subpath", allow_slash=True
        )
    if not names and not subpaths:
        raise ValueError("'find' must define 'name' or 'subpath'")

    entry_type = raw_find.get("type", "dir")
    if not isinstance(entry_type, str) or entry_type not in ALLOWED_ENTRY_TYPES:
        raise ValueError(
            f"find.type must be one of {sorted(ALLOWED_ENTRY_TYPES)}, got {entry_type!r}"
        )

    beside: tuple[str, ...] = ()
    if "beside" in raw_find:
        raw_beside = raw_find["beside"]
        if not isinstance(raw_beside, list) or not all(isinstance(v, str) for v in raw_beside):
            raise ValueError("find.beside must be a list of strings")
        for marker in raw_beside:
            if not marker or "/" in marker or "\\" in marker or marker in (".", ".."):
                raise ValueError(f"find.beside marker {marker!r} is invalid")
        beside = tuple(raw_beside)

    kind = raw_find.get("kind")
    if kind is not None:
        if not isinstance(kind, str) or kind not in ALLOWED_KINDS:
            raise ValueError(
                f"find.kind must be one of {sorted(ALLOWED_KINDS)}, got {kind!r}"
            )

    return FindSpec(
        names=names,
        subpaths=subpaths,
        entry_type=entry_type,
        beside=beside,
        kind=kind,
    )


def _parse_non_negative_number(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a non-negative number")
    num = float(value)
    if not math.isfinite(num) or num < 0:
        raise ValueError(f"{field_name} must be finite and >= 0")
    return num


def _parse_action(raw_action: Any) -> ActionSpec:
    if isinstance(raw_action, str):
        mapping = {
            "delete": ActionKind.RMTREE,
            "quarantine": ActionKind.QUARANTINE,
            "report": ActionKind.REPORT,
        }
        kind = mapping.get(raw_action)
        if kind is None:
            raise ValueError(
                f"action string must be one of {sorted(mapping)}, got {raw_action!r}"
            )
        return ActionSpec(kind=kind)
    if isinstance(raw_action, list):
        if not raw_action or not all(isinstance(arg, str) and arg for arg in raw_action):
            raise ValueError("command action must be a non-empty list of non-empty strings")
        return ActionSpec(kind=ActionKind.COMMAND, argv=tuple(raw_action))
    raise ValueError("action must be 'delete', 'quarantine', 'report', or a command list")


def _parse_rule(raw_rule: Any, *, index: int, seen_ids: set[str]) -> Rule:
    if not isinstance(raw_rule, dict):
        raise ValueError(f"rule[{index}] must be a table")

    raw_id = raw_rule.get("id")
    label = f"rule {raw_id!r}" if isinstance(raw_id, str) and raw_id else f"rule[{index}]"

    unknown = sorted(set(raw_rule.keys()) - ALLOWED_RULE_KEYS)
    if unknown:
        raise ValueError(f"{label}: unknown field(s): {', '.join(unknown)}")

    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError(f"{label}: 'id' must be a non-empty string")
    rule_id = raw_id.strip()
    if rule_id in seen_ids:
        raise ValueError(f"rule {rule_id!r}: duplicate rule id")

    provider = raw_rule.get("provider")
    if not isinstance(provider, str) or provider not in ALLOWED_PROVIDERS:
        raise ValueError(
            f"rule {rule_id!r}: provider must be one of {sorted(ALLOWED_PROVIDERS)}, got {provider!r}"
        )

    if "find" not in raw_rule:
        raise ValueError(f"rule {rule_id!r}: missing required field 'find'")
    try:
        find_spec = _parse_find(raw_rule["find"])
    except ValueError as exc:
        raise ValueError(f"rule {rule_id!r}: {exc}") from exc

    raw_cls = raw_rule.get("class")
    if not isinstance(raw_cls, str):
        raise ValueError(f"rule {rule_id!r}: 'class' must be a string")
    try:
        cls = Cls(raw_cls)
    except ValueError as exc:
        raise ValueError(
            f"rule {rule_id!r}: invalid class {raw_cls!r}"
        ) from exc

    if "prove" in raw_rule:
        raw_prove = raw_rule["prove"]
        if not isinstance(raw_prove, list) or not all(isinstance(p, str) for p in raw_prove):
            raise ValueError(f"rule {rule_id!r}: 'prove' must be a list of strings")
        bad_proofs = [p for p in raw_prove if p not in ALLOWED_PROOFS]
        if bad_proofs:
            raise ValueError(
                f"rule {rule_id!r}: unknown prove check(s): {', '.join(bad_proofs)}"
            )
        prove = tuple(raw_prove)
    else:
        prove = DEFAULT_PROOFS

    min_age_days = _parse_non_negative_number(
        raw_rule.get("min_age_days", 0.0), field_name=f"rule {rule_id!r} min_age_days"
    )
    min_size_mb = _parse_non_negative_number(
        raw_rule.get("min_size_mb", 0.0), field_name=f"rule {rule_id!r} min_size_mb"
    )

    if "action" not in raw_rule:
        raise ValueError(f"rule {rule_id!r}: missing required field 'action'")
    try:
        action = _parse_action(raw_rule["action"])
    except ValueError as exc:
        raise ValueError(f"rule {rule_id!r}: {exc}") from exc

    rebuild = raw_rule.get("rebuild", "")
    if not isinstance(rebuild, str):
        raise ValueError(f"rule {rule_id!r}: 'rebuild' must be a string")

    tier: str | None = None
    if "tier" in raw_rule:
        raw_tier = raw_rule["tier"]
        if not isinstance(raw_tier, str) or raw_tier not in ALLOWED_TIERS:
            raise ValueError(
                f"rule {rule_id!r}: tier must be one of {sorted(ALLOWED_TIERS)}, got {raw_tier!r}"
            )
        tier = raw_tier

    roots_from: str | None = None
    if "roots_from" in raw_rule:
        raw_roots_from = raw_rule["roots_from"]
        if not isinstance(raw_roots_from, str) or raw_roots_from not in ALLOWED_ROOTS_FROM:
            raise ValueError(
                f"rule {rule_id!r}: roots_from must be one of "
                f"{sorted(ALLOWED_ROOTS_FROM)}, got {raw_roots_from!r}"
            )
        roots_from = raw_roots_from

    seen_ids.add(rule_id)
    return Rule(
        id=rule_id,
        provider=provider,
        find=find_spec,
        cls=cls,
        prove=prove,
        min_age_days=min_age_days,
        min_size_mb=min_size_mb,
        action=action,
        rebuild=rebuild,
        tier=tier,
        roots_from=roots_from,
    )


def load_rules_text(text: str, *, source: str = "<string>") -> RuleLoadResult:
    """Parse and validate TOML rules text, rejecting invalid rules individually."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return RuleLoadResult(rules=(), errors=(f"{source}: invalid TOML ({exc})",))

    if not isinstance(data, dict):
        return RuleLoadResult(rules=(), errors=(f"{source}: top-level document must be a table",))

    errors: list[str] = []
    extra_top = sorted(set(data.keys()) - {"rule"})
    if extra_top:
        errors.append(f"{source}: unknown top-level key(s): {', '.join(extra_top)}")

    raw_rules = data.get("rule", [])
    if not isinstance(raw_rules, list):
        errors.append(f"{source}: 'rule' must be an array of tables ([[rule]])")
        return RuleLoadResult(rules=(), errors=tuple(errors))

    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for index, raw_rule in enumerate(raw_rules):
        try:
            rules.append(_parse_rule(raw_rule, index=index, seen_ids=seen_ids))
        except ValueError as exc:
            errors.append(f"{source}: {exc}")

    return RuleLoadResult(rules=tuple(rules), errors=tuple(errors))


def load_rules_file(path: Path) -> RuleLoadResult:
    """Read and validate TOML rules from a file on disk."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return RuleLoadResult(rules=(), errors=(f"{path}: cannot read rules ({exc})",))
    return load_rules_text(text, source=str(path))


def load_default_rules() -> RuleLoadResult:
    """Load the shipped default rules bundled with sweepsmith."""
    try:
        resource = resources.files("sweepsmith.rules").joinpath("default.toml")
        text = resource.read_text(encoding="utf-8")
        return load_rules_text(text, source="rules/default.toml")
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        fallback = Path(__file__).resolve().parent / "rules" / "default.toml"
        return load_rules_file(fallback)


def _is_bundle_name(spec: str) -> bool:
    return bool(spec) and "/" not in spec and "\\" not in spec and not spec.endswith(".toml")


def resolve_rules(spec: str | None) -> RuleLoadResult:
    """Resolve a ``--rules`` value: empty -> default, bare name -> bundled pack, else a file path."""
    if not spec:
        return load_default_rules()
    if not _is_bundle_name(spec):
        return load_rules_file(Path(spec))
    filename = f"{spec}.toml"
    source = f"rules/{filename}"
    if spec in (".", ".."):
        return RuleLoadResult(rules=(), errors=(f"unknown bundled rules {spec!r}",))
    bundled_dir = Path(__file__).resolve().parent / "rules"
    try:
        text = resources.files("sweepsmith.rules").joinpath(filename).read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        candidate = bundled_dir / filename
        try:
            text = candidate.read_text(encoding="utf-8")
        except OSError:
            return RuleLoadResult(
                rules=(),
                errors=(f"unknown bundled rules {spec!r} (no {source}); pass a file path ending in .toml",),
            )
    return load_rules_text(text, source=source)


__all__ = [
    "ALLOWED_ROOTS_FROM",
    "resolve_rules",
    "ALLOWED_ENTRY_TYPES",
    "ALLOWED_FIND_KEYS",
    "ALLOWED_KINDS",
    "ALLOWED_PROOFS",
    "ALLOWED_PROVIDERS",
    "ALLOWED_RULE_KEYS",
    "ALLOWED_TIERS",
    "DEFAULT_PROOFS",
    "FindSpec",
    "Rule",
    "RuleLoadResult",
    "load_default_rules",
    "load_rules_file",
    "load_rules_text",
]
