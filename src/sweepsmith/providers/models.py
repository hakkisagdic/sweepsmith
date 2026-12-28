"""Read-only Models provider reporting Hugging Face hub, Ollama, and loose model weights."""

from __future__ import annotations

import fnmatch
import json
import os
import pwd
import re
import shutil
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from sweepsmith.config import RepoConfig, load_repo_config
from sweepsmith.detect import is_symlink_escaping, normalize_fs_path
from sweepsmith.engine import can_descend, is_protected
from sweepsmith.model import (
    ActionKind,
    ActionSpec,
    Cls,
    Item,
    ScanContext,
    Verdict,
    make_item_id,
)
from sweepsmith.report import format_bytes

WEIGHT_EXTENSIONS = frozenset({".gguf", ".safetensors", ".bin"})
MIN_LOOSE_WEIGHT_BYTES = 1_000_000_000

_HF_HUB_PREFIXES = ("models--", "datasets--", "spaces--")
_GENERIC_MODEL_DIRS = frozenset(
    {
        "models",
        "model",
        "weights",
        "checkpoints",
        "ckpt",
        "data",
        "downloads",
        "tmp",
        "temp",
        "blobs",
        "cache",
    }
)

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([kmgtpe]?i?b)?\s*$", re.IGNORECASE)
_SI_UNITS = {
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "pb": 1000**5,
}
_IEC_UNITS = {
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
    "pib": 1024**5,
}
_OLLAMA_DEFAULT_HOST = "registry.ollama.ai"
_OLLAMA_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_AGE_RE = re.compile(
    r"^\s*(an?|about\s+an?|\d+(?:\.\d+)?)\s+"
    r"(second|minute|hour|day|week|month|year)s?\s+ago\s*$",
    re.IGNORECASE,
)
_AGE_UNIT_DAYS = {
    "second": 1.0 / 86400.0,
    "minute": 1.0 / 1440.0,
    "hour": 1.0 / 24.0,
    "day": 1.0,
    "week": 7.0,
    "month": 30.0,
    "year": 365.0,
}


def _safe_virtual_segment(raw: str) -> str:
    cleaned = raw.strip().lstrip("/").replace("/", "_")
    if not cleaned:
        return "unnamed"
    if cleaned.startswith("."):
        return "_" + cleaned
    return cleaned


def _parse_size_bytes(raw: str) -> int | None:
    text = raw.strip()
    if not text or text == "-":
        return 0
    match = _SIZE_RE.match(text)
    if not match:
        return None
    num = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    mult = _IEC_UNITS[unit] if unit in _IEC_UNITS else _SI_UNITS.get(unit, 1)
    return max(0, int(num * mult))


def _parse_relative_age_days(raw: str) -> float:
    text = raw.strip().lower()
    if not text or "less than" in text or text == "just now":
        return 0.0
    match = _AGE_RE.match(text)
    if not match:
        return 0.0
    qty_token = match.group(1)
    unit = match.group(2).lower()
    qty = 1.0 if qty_token.startswith(("a", "about")) else float(qty_token)
    return max(0.0, qty * _AGE_UNIT_DAYS.get(unit, 0.0))


def _measure_du_bytes(path: Path, ctx: ScanContext) -> tuple[int | None, str | None]:
    res = ctx.runner.run(["du", "-skP", os.fspath(path)])
    if not res.ok:
        return None, res.reason or "du failed"

    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not lines:
        return None, "empty du output"

    first_token = lines[-1].split()[0]
    try:
        kb = int(first_token)
    except ValueError:
        return None, f"invalid du output: {first_token!r}"
    if kb < 0:
        return None, f"negative du output: {kb}"
    return kb * 1024, None


def _matches_prefix_or_glob(name: str, pattern: str) -> bool:
    if any(ch in pattern for ch in "*?["):
        return fnmatch.fnmatchcase(name, pattern)
    return name.startswith(pattern)


def _guess_loose_owner(
    file_path: Path,
    *,
    root: Path,
    ctx: ScanContext,
    repo_cfg: RepoConfig | None,
    uid: int,
) -> str:
    if repo_cfg is not None and repo_cfg.owner:
        return repo_cfg.owner

    try:
        rel_parts = file_path.relative_to(root).parts
    except ValueError:
        rel_parts = ()

    dir_parts = rel_parts[:-1] if len(rel_parts) > 1 else ()
    search_segments = (*dir_parts, root.name)

    for seg in search_segments:
        for pat, owner in ctx.machine.temp_prefixes.items():
            if _matches_prefix_or_glob(seg, pat):
                return owner

    sessions = getattr(ctx.machine, "sessions", ())
    for seg in search_segments:
        for sess in sessions:
            if seg == sess or seg.startswith((sess + "-", sess + "_")):
                return sess

    for seg in dir_parts:
        if not seg.startswith(".") and seg.lower() not in _GENERIC_MODEL_DIRS:
            return seg

    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid:{uid}"


def _hf_undo_command(dir_name: str) -> str:
    kind_prefix, _, rest = dir_name.partition("--")
    if not rest:
        return "hf download"
    repo_id = rest.replace("--", "/", 1)
    if kind_prefix == "datasets":
        return f"hf download {repo_id} --repo-type dataset"
    if kind_prefix == "spaces":
        return f"hf download {repo_id} --repo-type space"
    return f"hf download {repo_id}"


def _discover_hf_hub_dirs(ctx: ScanContext) -> list[Path]:
    candidates: list[Path] = []
    env_hub = ctx.env.get("HF_HUB_CACHE", "").strip()
    env_hf_home = ctx.env.get("HF_HOME", "").strip()
    if env_hub:
        candidates.append(Path(env_hub))
    elif env_hf_home:
        candidates.append(Path(env_hf_home) / "hub")
    else:
        candidates.append(ctx.home / ".cache" / "huggingface" / "hub")

    for root in ctx.roots:
        candidates.append(root / ".cache" / "huggingface" / "hub")

    unique: list[Path] = []
    seen: set[str] = set()
    for cand in candidates:
        norm = normalize_fs_path(cand)
        if norm in seen:
            continue
        seen.add(norm)
        unique.append(cand)
    return unique


def _is_hf_repo_dir(path: Path) -> bool:
    """True for the cache folder of one Hugging Face repository (it keeps files in blobs/)."""
    blobs = path / "blobs"
    return path.name.startswith(_HF_HUB_PREFIXES) and blobs.is_dir() and not blobs.is_symlink()


def _hf_repo_item(repo_dir: Path, ctx: ScanContext) -> Item | None:
    """Report one cached repository; du counts each blob once and never follows snapshot links."""
    try:
        st = os.lstat(repo_dir)
    except OSError as exc:
        ctx.warnings.append(f"cannot stat {repo_dir}: {exc}")
        return None

    size_bytes, size_err = _measure_du_bytes(repo_dir, ctx)
    cls = Cls.REGENERABLE
    reason = "report only"
    undo = _hf_undo_command(repo_dir.name)
    if size_err is not None or size_bytes is None:
        size_bytes = 0
        cls = Cls.UNKNOWN
        reason = size_err or "size unknown"
        if not reason.startswith("unsure: "):
            reason = f"unsure: {reason}"
        undo = ""

    return Item(
        id=make_item_id("models", "model", os.fspath(repo_dir)),
        provider="models",
        kind="model",
        path=os.fspath(repo_dir),
        size_bytes=size_bytes,
        age_days=max(0.0, (ctx.now - st.st_mtime) / 86400.0),
        owner=None,
        cls=cls,
        verdict=Verdict.KEEP,
        reason=reason,
        action=ActionSpec(ActionKind.REPORT),
        undo=undo,
        category="models",
    )


def _scan_hf_hub(ctx: ScanContext, hub_dirs: list[Path]) -> tuple[list[Item], set[str]]:
    """The repositories in the hub folders, and the real paths of the folders that were read."""
    items: list[Item] = []
    read: set[str] = set()
    extra_protected = getattr(ctx.machine, "protected", ())
    mc_path = getattr(ctx, "machine_config_path", None)

    for hub_dir in hub_dirs:
        if not os.path.lexists(hub_dir) or hub_dir.is_symlink() or not hub_dir.is_dir():
            continue
        if is_protected(
            hub_dir,
            home=ctx.home,
            state_dir=ctx.state_dir,
            machine_config_path=mc_path,
            extra_protected=extra_protected,
            roots=ctx.roots,
        ):
            continue

        real = normalize_fs_path(os.path.realpath(hub_dir))
        if real in read:
            continue  # the same folder under another name

        try:
            with os.scandir(hub_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            ctx.warnings.append(f"cannot read HF hub directory {hub_dir}: {exc}")
            continue
        read.add(real)

        for entry in entries:
            if entry.name.startswith(".") or not entry.name.startswith(_HF_HUB_PREFIXES):
                continue
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue

            entry_path = Path(entry.path)
            if is_protected(
                entry_path,
                home=ctx.home,
                state_dir=ctx.state_dir,
                machine_config_path=mc_path,
                extra_protected=extra_protected,
                roots=ctx.roots,
            ):
                continue

            item = _hf_repo_item(entry_path, ctx)
            if item is not None:
                items.append(item)
    return items, read


def _make_ollama_unsure(reason: str) -> Item:
    clean = reason.strip() or "ollama list failed"
    if not clean.startswith("unsure: "):
        clean = f"unsure: {clean}"
    return Item(
        id=make_item_id("models", "model", "//ollama/daemon"),
        provider="models",
        kind="model",
        path="//ollama/daemon",
        size_bytes=0,
        age_days=0.0,
        owner=None,
        cls=Cls.UNKNOWN,
        verdict=Verdict.KEEP,
        reason=clean,
        action=ActionSpec(ActionKind.REPORT),
        undo="",
        category="models",
    )


def _ollama_model_name(parts: tuple[str, ...]) -> str:
    """Turn a manifest path (host, namespace, model, tag) into the name `ollama list` shows."""
    repo, tag = parts[:-1], parts[-1]
    if repo[:1] == (_OLLAMA_DEFAULT_HOST,):
        repo = repo[1:]
        if repo[:1] == ("library",):
            repo = repo[1:]
    return f"{'/'.join(repo)}:{tag}"


def _read_ollama_store(ctx: ScanContext) -> dict[str, dict[str, int]] | None:
    """Map each model name to its blobs {digest: bytes}; None unless all of it can be read."""
    env_models = ctx.env.get("OLLAMA_MODELS", "").strip()
    store = Path(env_models) if env_models else ctx.home / ".ollama" / "models"
    exclude = getattr(ctx, "exclude", None)
    if exclude and exclude.matches(store):
        return None

    def stop(exc: OSError) -> None:
        raise exc

    manifests = store / "manifests"
    models: dict[str, dict[str, int]] = {}
    try:
        for folder, _, names in os.walk(manifests, onerror=stop):
            for name in names:
                if name.startswith("."):
                    continue
                path = Path(folder) / name
                manifest = json.loads(path.read_text(encoding="utf-8"))
                blobs: dict[str, int] = {}
                for part in (manifest["config"], *manifest["layers"]):
                    digest = part["digest"]
                    if not _OLLAMA_DIGEST_RE.match(digest):
                        return None
                    blob = store / "blobs" / digest.replace(":", "-")
                    blobs[digest] = os.lstat(blob).st_size
                models[_ollama_model_name(path.relative_to(manifests).parts)] = blobs
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return models


def _scan_ollama(ctx: ScanContext) -> list[Item]:
    runner_env = getattr(ctx.runner, "env", None)
    if runner_env is not None and "PATH" in runner_env:
        path_env: str | None = runner_env["PATH"]
    elif "PATH" in ctx.env:
        path_env = ctx.env["PATH"]
    else:
        path_env = None
    if path_env == "" or shutil.which("ollama", path=path_env) is None:
        ctx.warnings.append("ollama: not installed")
        return []

    res = ctx.runner.run(["ollama", "list"])
    if not res.ok:
        return [_make_ollama_unsure(res.reason or res.stderr.strip() or "ollama list failed")]

    lines = [ln.rstrip() for ln in res.stdout.splitlines() if ln.strip()]
    if not lines:
        return [_make_ollama_unsure("empty ollama list output")]

    header_cols = [c.upper() for c in re.split(r"\s{2,}|\t+", lines[0].strip())]
    if len(header_cols) < 3 or header_cols[0] != "NAME" or "SIZE" not in header_cols:
        return [_make_ollama_unsure("unparsable ollama list output")]

    rows: list[tuple[str, int, float]] = []
    for line in lines[1:]:
        cols = re.split(r"\s{2,}|\t+", line.strip())
        if len(cols) < 3:
            return [_make_ollama_unsure(f"unparsable ollama row: {line.strip()!r}")]

        name = cols[0].strip()
        if not name:
            return [_make_ollama_unsure(f"missing model name in ollama row: {line.strip()!r}")]

        size_idx = header_cols.index("SIZE")
        if size_idx >= len(cols):
            return [_make_ollama_unsure(f"missing size in ollama row: {line.strip()!r}")]
        size_bytes = _parse_size_bytes(cols[size_idx])
        if size_bytes is None:
            return [_make_ollama_unsure(f"unparsable ollama size: {cols[size_idx]!r}")]

        age_days = 0.0
        if "MODIFIED" in header_cols:
            mod_idx = header_cols.index("MODIFIED")
            if mod_idx < len(cols):
                age_days = _parse_relative_age_days(cols[mod_idx])
        rows.append((name, size_bytes, age_days))

    # Models share blobs. When the store is readable every blob counts once: a model shows
    # the blobs only it uses, and the shared ones form one item of their own.
    store = _read_ollama_store(ctx) if rows else None
    if store is not None and any(name not in store for name, _, _ in rows):
        store = None
    if store is None and len(rows) > 1:
        ctx.warnings.append(
            "ollama: model store not readable; sizes come from `ollama list` and may count "
            "shared blobs more than once"
        )
    users = Counter(digest for blobs in (store or {}).values() for digest in blobs)

    items: list[Item] = []
    shared_blobs: dict[str, int] = {}
    for name, size_bytes, age_days in rows:
        reason = "report only"
        if store is not None:
            shared = {d: size for d, size in store[name].items() if users[d] > 1}
            shared_blobs.update(shared)
            shared_bytes = sum(shared.values())
            size_bytes = sum(store[name].values()) - shared_bytes
            if shared_bytes > 0:
                reason = f"report only; {format_bytes(shared_bytes)} more is shared with other models"
        virtual_path = f"//ollama/model/{_safe_virtual_segment(name)}"
        items.append(
            Item(
                id=make_item_id("models", "model", virtual_path),
                provider="models",
                kind="model",
                path=virtual_path,
                size_bytes=size_bytes,
                age_days=age_days,
                owner=None,
                cls=Cls.REGENERABLE,
                verdict=Verdict.KEEP,
                reason=reason,
                action=ActionSpec(ActionKind.REPORT),
                undo=f"ollama pull {name}",
                category="models",
            )
        )
    if shared_blobs:
        items.append(
            Item(
                id=make_item_id("models", "shared-blobs", "//ollama/shared-blobs"),
                provider="models",
                kind="shared-blobs",
                path="//ollama/shared-blobs",
                size_bytes=sum(shared_blobs.values()),
                age_days=0.0,
                owner=None,
                cls=Cls.REGENERABLE,
                verdict=Verdict.KEEP,
                reason="report only: blobs used by more than one model",
                action=ActionSpec(ActionKind.REPORT),
                undo="",
                category="models",
            )
        )
    return items


_LOOSE_WALK_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".next",
        ".turbo",
        ".gradle",
        ".terraform",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)


def _entry_device(entry: os.DirEntry[str]) -> int | None:
    try:
        return entry.stat(follow_symlinks=False).st_dev
    except OSError:
        return None


def _scan_loose_weights(
    ctx: ScanContext,
    *,
    skip_dirs: set[str],
) -> list[Item]:
    items: list[Item] = []
    seen_files: set[str] = set()
    extra_protected = getattr(ctx.machine, "protected", ())
    mc_path = getattr(ctx, "machine_config_path", None)

    exclude = getattr(ctx, "exclude", None)
    for root in ctx.roots:
        if not os.path.lexists(root) or root.is_symlink() or not root.is_dir():
            continue
        if is_symlink_escaping(root, ctx.roots):
            continue
        try:
            root_dev: int | None = os.stat(root).st_dev
        except OSError:
            root_dev = None

        stack: list[tuple[Path, RepoConfig | None]] = [(root, None)]
        while stack:
            current_dir, inherited_repo_cfg = stack.pop()
            if normalize_fs_path(current_dir) in skip_dirs:
                continue
            if not can_descend(
                current_dir,
                home=ctx.home,
                state_dir=ctx.state_dir,
                machine_config_path=mc_path,
                extra_protected=extra_protected,
                roots=ctx.roots,
            ):
                continue

            active_repo_cfg = inherited_repo_cfg
            cfg_candidate = current_dir / ".sweepsmith.toml"
            if os.path.lexists(cfg_candidate):
                loaded_repo = load_repo_config(
                    cfg_candidate, repo_root=current_dir, warnings=None
                )
                if loaded_repo is not None:
                    active_repo_cfg = loaded_repo

            try:
                with os.scandir(current_dir) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                continue

            for entry in entries:
                if entry.is_symlink():
                    continue
                entry_path = Path(entry.path)
                norm_entry = normalize_fs_path(entry_path)

                if entry.is_dir(follow_symlinks=False):
                    if norm_entry in skip_dirs:
                        continue
                    if entry.name in _LOOSE_WALK_SKIP_DIRS:
                        # Dependency/build/cache trees: owned by the fs provider, and
                        # walking them again was the bulk of this provider's time.
                        continue
                    if exclude and exclude.matches(entry_path):
                        continue
                    if root_dev is not None and _entry_device(entry) != root_dev:
                        continue  # a mounted volume: never walk into it
                    if can_descend(
                        entry_path,
                        home=ctx.home,
                        state_dir=ctx.state_dir,
                        machine_config_path=mc_path,
                        extra_protected=extra_protected,
                        roots=ctx.roots,
                    ):
                        if not _is_hf_repo_dir(entry_path):
                            stack.append((entry_path, active_repo_cfg))
                        elif norm_entry not in seen_files:
                            # A cache outside the usual hub folders: blobs have no weight
                            # suffix and snapshots only link to them, so take the whole repo.
                            seen_files.add(norm_entry)
                            hf_item = _hf_repo_item(entry_path, ctx)
                            if hf_item is not None:
                                items.append(hf_item)
                    continue

                if not entry.is_file(follow_symlinks=False):
                    continue
                if Path(entry.name).suffix.lower() not in WEIGHT_EXTENSIONS:
                    continue
                if is_protected(
                    entry_path,
                    home=ctx.home,
                    state_dir=ctx.state_dir,
                    machine_config_path=mc_path,
                    extra_protected=extra_protected,
                    roots=ctx.roots,
                ):
                    continue
                if norm_entry in seen_files:
                    continue

                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    ctx.warnings.append(f"cannot stat {entry_path}: {exc}")
                    continue

                if st.st_size < MIN_LOOSE_WEIGHT_BYTES:
                    continue

                seen_files.add(norm_entry)
                age_days = max(0.0, (ctx.now - st.st_mtime) / 86400.0)
                owner = _guess_loose_owner(
                    entry_path,
                    root=root,
                    ctx=ctx,
                    repo_cfg=active_repo_cfg,
                    uid=st.st_uid,
                )
                items.append(
                    Item(
                        id=make_item_id("models", "model", os.fspath(entry_path)),
                        provider="models",
                        kind="model",
                        path=os.fspath(entry_path),
                        size_bytes=st.st_size,
                        age_days=age_days,
                        owner=owner,
                        cls=Cls.AUTHORED,
                        verdict=Verdict.KEEP,
                        reason="report only: loose model weights",
                        action=ActionSpec(ActionKind.REPORT),
                        undo="",
                        category="models",
                    )
                )

    return items


class ModelsProvider:
    """Read-only model store provider for Hugging Face hub, Ollama, and loose weights."""

    def scan(self, ctx: ScanContext) -> Iterable[Item]:
        hf_hub_dirs = _discover_hf_hub_dirs(ctx)
        items: list[Item] = []
        hub_items, hubs_read = _scan_hf_hub(ctx, hf_hub_dirs)
        items.extend(hub_items)
        items.extend(_scan_ollama(ctx))

        skip_dirs = {normalize_fs_path(p) for p in hf_hub_dirs}
        skip_dirs.add(normalize_fs_path(ctx.home / ".ollama"))
        ollama_models_env = ctx.env.get("OLLAMA_MODELS", "").strip()
        if ollama_models_env:
            skip_dirs.add(normalize_fs_path(Path(ollama_models_env)))
        # A hub that was read can be reached again by its real path, for example when ~/.cache is a link. One that
        # was passed over, such as a link itself, is still found by the walk below.
        skip_dirs |= hubs_read

        items.extend(_scan_loose_weights(ctx, skip_dirs=skip_dirs))
        return items


def get_provider() -> ModelsProvider:
    """Factory used by dynamic provider discovery."""
    return ModelsProvider()


__all__ = ["MIN_LOOSE_WEIGHT_BYTES", "WEIGHT_EXTENSIONS", "ModelsProvider", "get_provider"]
