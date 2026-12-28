"""Read-only Docker provider reporting containers, images, volumes, and build cache."""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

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
_STOPPED_CONTAINER_STATES = frozenset({"exited", "created", "dead"})
_REPORT_ONLY_REASON = "report only: Docker store"


def _clean_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


def _safe_virtual_segment(raw: str) -> str:
    cleaned = raw.strip().lstrip("/").replace("/", "_")
    if not cleaned:
        return "unnamed"
    if cleaned.startswith("."):
        return "_" + cleaned
    return cleaned


def _parse_size_bytes(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None:
        return 0
    if isinstance(raw, (int, float)):
        return max(0, int(raw))
    if not isinstance(raw, str):
        return 0
    head = raw.split("(", 1)[0].strip()
    if not head or head.lower() == "n/a":
        return 0
    match = _SIZE_RE.match(head)
    if not match:
        return 0
    num = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    if unit in _IEC_UNITS:
        mult = _IEC_UNITS[unit]
    else:
        mult = _SI_UNITS.get(unit, 1)
    return max(0, int(num * mult))


def _short_image_id(raw: Any) -> str:
    return str(raw or "").strip().removeprefix("sha256:")[:12]


def _unique_image_sizes(df_rows: list[dict[str, Any]] | None) -> dict[str, tuple[int, int]]:
    """Map short image id to (unique, shared) bytes from verbose `docker system df` output."""
    image_rows = df_rows[0].get("Images") if df_rows else None
    if not isinstance(image_rows, list):
        return {}
    sizes: dict[str, tuple[int, int]] = {}
    for row in image_rows:
        if not isinstance(row, dict):
            continue
        short_id = _short_image_id(row.get("ID"))
        unique = row.get("UniqueSize")
        # Docker prints "N/A" when it did not compute the size; that is not zero.
        if short_id and isinstance(unique, str) and _SIZE_RE.match(unique):
            sizes[short_id] = (
                _parse_size_bytes(unique),
                _parse_size_bytes(row.get("SharedSize")),
            )
    return sizes


def _parse_labels(raw: Any) -> dict[str, str]:
    if isinstance(raw, dict):
        return {
            str(k).strip(): str(v).strip()
            for k, v in raw.items()
            if str(k).strip()
        }
    if isinstance(raw, str) and raw.strip():
        out: dict[str, str] = {}
        for part in raw.split(","):
            if "=" not in part:
                continue
            key, val = part.split("=", 1)
            key_s = key.strip()
            if key_s:
                out[key_s] = val.strip()
        return out
    return {}


def _parse_timestamp_age_days(raw: Any, now: float) -> float:
    if not isinstance(raw, str) or not raw.strip():
        return 0.0
    text = raw.strip()
    # Handle ISO-8601 timestamps (including trailing Z and >6 fractional digits)
    iso_candidate = text
    if iso_candidate.endswith("Z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"
    iso_candidate = re.sub(r"\.(\d{6})\d+", r".\1", iso_candidate)
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return max(0.0, (now - dt.timestamp()) / 86400.0)
    except ValueError:
        pass

    # Handle `docker ps` / `docker images` CreatedAt format: "2026-11-15 10:00:00 +0000 UTC"
    parts = text.split()
    if len(parts) >= 3:
        candidate = " ".join(parts[:3])
        try:
            dt = datetime.strptime(candidate, "%Y-%m-%d %H:%M:%S %z")
            return max(0.0, (now - dt.timestamp()) / 86400.0)
        except ValueError:
            pass
    return 0.0


def _parse_json_output(stdout: str, *, allow_single_dict: bool = False) -> list[dict[str, Any]]:
    stripped = stdout.strip()
    if not stripped:
        return []
    # Try parsing as a complete JSON document first (array or object).
    if stripped.startswith("[") or (allow_single_dict and stripped.startswith("{")):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                if not all(isinstance(row, dict) for row in parsed):
                    raise TypeError("unexpected non-object element in docker JSON array")
                return list(parsed)
            if isinstance(parsed, dict):
                return [parsed]
        except json.JSONDecodeError:
            if stripped.startswith("["):
                raise

    # Parse NDJSON (one JSON object per non-empty line)
    rows: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        item_line = line.strip()
        if not item_line:
            continue
        parsed_line = json.loads(item_line)
        if not isinstance(parsed_line, dict):
            raise TypeError("expected JSON object per line from docker output")
        rows.append(parsed_line)
    return rows


def _make_unsure_item(kind: str, ref: str, reason: str) -> Item:
    clean_reason = reason.strip() or "docker query failed"
    if not clean_reason.startswith("unsure: "):
        clean_reason = f"unsure: {clean_reason}"
    return Item(
        id=make_item_id("docker", kind, ref),
        provider="docker",
        kind=kind,
        path=ref,
        size_bytes=0,
        age_days=0.0,
        owner=None,
        cls=Cls.UNKNOWN,
        verdict=Verdict.KEEP,
        reason=clean_reason,
        action=ActionSpec(ActionKind.REPORT),
        undo="",
        category="docker",
    )


def _matches_run_ownership(
    labels: dict[str, str],
    *,
    run_owner: str | None,
    run_item: str | None,
) -> tuple[bool, str | None]:
    lbl_owner = _clean_str(labels.get("sweepsmith.owner"))
    lbl_item = _clean_str(labels.get("sweepsmith.item"))

    if run_item is not None and lbl_item == run_item:
        owner = lbl_owner or run_owner or lbl_item
        return True, owner

    if (
        run_owner is not None
        and lbl_owner == run_owner
        and (run_item is None or lbl_item is None or lbl_item == run_item)
    ):
        return True, lbl_owner

    owner = lbl_owner or lbl_item
    return False, owner


def _is_container_active(row: dict[str, Any], inspect_rec: dict[str, Any] | None) -> bool:
    if inspect_rec is not None:
        state_obj = inspect_rec.get("State")
        if isinstance(state_obj, dict):
            if any(bool(state_obj.get(flag)) for flag in ("Running", "Paused", "Restarting")):
                return True
            st_status = str(state_obj.get("Status", "")).strip().lower()
            if st_status and st_status not in _STOPPED_CONTAINER_STATES:
                return True

    state_str = str(row.get("State", "")).strip().lower()
    if state_str:
        return state_str not in _STOPPED_CONTAINER_STATES

    status_str = str(row.get("Status", "")).strip().lower()
    if status_str.startswith(("up ", "restarting ", "created", "paused")):
        return not status_str.startswith("created")
    return True


def _extract_inspect_labels(inspect_rec: dict[str, Any] | None) -> dict[str, str]:
    if inspect_rec is None:
        return {}
    direct = _parse_labels(inspect_rec.get("Labels"))
    cfg = inspect_rec.get("Config")
    if isinstance(cfg, dict):
        merged = dict(direct)
        merged.update(_parse_labels(cfg.get("Labels")))
        return merged
    return direct


class DockerProvider:
    """Read-only Docker provider using allowlisted --format CLI queries."""

    def __init__(self, *, owner: str | None = None, item: str | None = None) -> None:
        self._owner = _clean_str(owner)
        self._item = _clean_str(item)

    def _resolve_identity(self, ctx: ScanContext) -> tuple[str | None, str | None]:
        run_owner = (
            self._owner
            or _clean_str(getattr(ctx, "owner", None))
            or _clean_str(ctx.env.get("SWEEPSMITH_OWNER"))
        )
        run_item = (
            self._item
            or _clean_str(getattr(ctx, "item", None))
            or _clean_str(ctx.env.get("SWEEPSMITH_ITEM"))
        )
        return run_owner, run_item

    def _run_json_cmd(
        self,
        ctx: ScanContext,
        argv: list[str],
        *,
        allow_single_dict: bool = False,
    ) -> tuple[list[dict[str, Any]] | None, str | None]:
        res = ctx.runner.run(argv)
        if not res.ok:
            detail = res.reason or res.stderr.strip() or f"{argv[1]} failed"
            return None, detail
        try:
            rows = _parse_json_output(res.stdout, allow_single_dict=allow_single_dict)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return None, f"unparsable docker {argv[1]} JSON: {exc}"
        return rows, None

    def _inspect_targets(
        self, ctx: ScanContext, targets: list[str]
    ) -> tuple[dict[str, dict[str, Any]], str | None]:
        if not targets:
            return {}, None
        deduped = list(dict.fromkeys(t for t in targets if t))
        records_by_key: dict[str, dict[str, Any]] = {}
        chunk_size = 64
        for start in range(0, len(deduped), chunk_size):
            batch = deduped[start : start + chunk_size]
            rows, err = self._run_json_cmd(
                ctx,
                ["docker", "inspect", "-s", "--format", "{{json .}}", *batch],
            )
            if err is not None or rows is None:
                return records_by_key, err or "docker inspect failed"
            for rec in rows:
                for key_field in ("Id", "Name"):
                    val = rec.get(key_field)
                    if isinstance(val, str) and val:
                        records_by_key[val] = rec
                        if key_field == "Name" and val.startswith("/"):
                            records_by_key.setdefault(val[1:], rec)
                        if key_field == "Id":
                            short_id = val.removeprefix("sha256:")
                            if short_id != val:
                                records_by_key.setdefault(short_id, rec)
                            if len(short_id) >= 12:
                                records_by_key.setdefault(short_id[:12], rec)
                repo_tags = rec.get("RepoTags")
                if isinstance(repo_tags, list):
                    for tag in repo_tags:
                        if isinstance(tag, str) and tag:
                            records_by_key[tag] = rec
        return records_by_key, None

    def scan(self, ctx: ScanContext) -> Iterable[Item]:
        runner_env = getattr(ctx.runner, "env", None)
        if runner_env is not None and "PATH" in runner_env:
            path_env: str | None = runner_env["PATH"]
        elif "PATH" in ctx.env:
            path_env = ctx.env["PATH"]
        else:
            path_env = None
        if path_env == "" or shutil.which("docker", path=path_env) is None:
            ctx.warnings.append("docker: not installed")
            return []

        run_owner, run_item = self._resolve_identity(ctx)

        ps_rows, ps_err = self._run_json_cmd(
            ctx, ["docker", "ps", "-a", "-s", "--format", "{{json .}}"]
        )
        if ps_err is not None or ps_rows is None:
            return [_make_unsure_item("container", "//docker/daemon", ps_err or "docker ps failed")]

        items: list[Item] = []

        img_rows, img_err = self._run_json_cmd(
            ctx, ["docker", "images", "--format", "{{json .}}"]
        )
        if img_err is not None:
            items.append(_make_unsure_item("image", "//docker/images", img_err))
            img_rows = []

        vol_rows, vol_err = self._run_json_cmd(
            ctx, ["docker", "volume", "ls", "--format", "{{json .}}"]
        )
        if vol_err is not None:
            items.append(_make_unsure_item("volume", "//docker/volumes", vol_err))
            vol_rows = []

        df_rows, df_err = self._run_json_cmd(
            ctx,
            ["docker", "system", "df", "-v", "--format", "{{json .}}"],
            allow_single_dict=True,
        )
        if df_err is not None:
            items.append(_make_unsure_item("build-cache", "//docker/system-df", df_err))
            df_rows = []

        # Build target list for a batched docker inspect call to obtain exact Labels and sizes.
        inspect_targets: list[str] = []
        for row in ps_rows:
            cid = str(row.get("ID", "")).strip()
            cname = str(row.get("Names", "")).strip()
            if cid or cname:
                inspect_targets.append(cid or cname)
        for row in img_rows or ():
            iid = str(row.get("ID", "")).strip()
            if iid:
                inspect_targets.append(iid)
        for row in vol_rows or ():
            vname = str(row.get("Name", "")).strip()
            if vname:
                inspect_targets.append(vname)

        inspect_map, inspect_err = self._inspect_targets(ctx, inspect_targets)
        if inspect_err is not None:
            items.append(_make_unsure_item("container", "//docker/inspect", inspect_err))

        # 1. Containers (D1, D2, D3)
        active_image_refs: set[str] = set()
        for row in ps_rows:
            cid = str(row.get("ID", "")).strip()
            cname = str(row.get("Names", "")).strip()
            image_ref = str(row.get("Image", "")).strip()
            inspect_rec = inspect_map.get(cid) or inspect_map.get(cname)

            if _is_container_active(row, inspect_rec):
                if image_ref:
                    active_image_refs.add(image_ref)
                if inspect_rec is not None:
                    img_id_ref = str(inspect_rec.get("Image", "")).strip()
                    if img_id_ref:
                        active_image_refs.add(img_id_ref)
                continue

            labels = _parse_labels(row.get("Labels"))
            labels.update(_extract_inspect_labels(inspect_rec))
            matches_run, owner = _matches_run_ownership(
                labels, run_owner=run_owner, run_item=run_item
            )
            cls = Cls.REGENERABLE if matches_run else Cls.FOREIGN

            size_bytes = 0
            if inspect_rec is not None and isinstance(inspect_rec.get("SizeRw"), int):
                size_bytes = max(0, int(inspect_rec["SizeRw"]))
            if size_bytes == 0:
                size_bytes = _parse_size_bytes(row.get("Size"))

            created_raw = row.get("CreatedAt") or (
                inspect_rec.get("Created") if inspect_rec is not None else ""
            )
            age_days = _parse_timestamp_age_days(created_raw, ctx.now)

            display_ref = _safe_virtual_segment(cname or cid)
            virtual_path = f"//docker/container/{display_ref}"
            undo_hint = f"docker run {image_ref}" if image_ref else ""

            items.append(
                Item(
                    id=make_item_id("docker", "container", virtual_path),
                    provider="docker",
                    kind="container",
                    path=virtual_path,
                    size_bytes=size_bytes,
                    age_days=age_days,
                    owner=owner,
                    cls=cls,
                    verdict=Verdict.KEEP,
                    reason=_REPORT_ONLY_REASON,
                    action=ActionSpec(ActionKind.REPORT),
                    undo=undo_hint,
                    category="docker",
                )
            )

        # 2. Images (D2, D3) - deduplicated by ID
        images_by_id: dict[str, dict[str, Any]] = {}
        for idx, row in enumerate(img_rows or ()):
            iid = str(row.get("ID", "")).strip()
            repo = str(row.get("Repository", "<none>")).strip()
            tag = str(row.get("Tag", "<none>")).strip()
            ref = f"{repo}:{tag}" if repo and tag else ""
            key = iid or ref or f"unnamed-{idx}"
            bucket = images_by_id.setdefault(
                key,
                {
                    "id": iid,
                    "refs": [],
                    "row": row,
                },
            )
            if ref and ref not in bucket["refs"]:
                bucket["refs"].append(ref)

        unique_sizes = _unique_image_sizes(df_rows)
        without_unique = 0
        for key, img_info in images_by_id.items():
            iid = img_info["id"]
            row = img_info["row"]
            refs: list[str] = img_info["refs"]
            inspect_rec = inspect_map.get(iid)
            if inspect_rec is None:
                for ref in refs:
                    if ref in inspect_map:
                        inspect_rec = inspect_map[ref]
                        break

            labels = _parse_labels(row.get("Labels"))
            labels.update(_extract_inspect_labels(inspect_rec))

            in_use_by_running = (bool(iid) and iid in active_image_refs) or any(
                ref in active_image_refs for ref in refs
            )
            matches_run, owner = _matches_run_ownership(
                labels, run_owner=run_owner, run_item=run_item
            )
            if in_use_by_running:
                cls = Cls.FOREIGN
                reason = f"in use by running container; {_REPORT_ONLY_REASON}"
            else:
                cls = Cls.REGENERABLE if matches_run else Cls.FOREIGN
                reason = _REPORT_ONLY_REASON

            size_bytes = 0
            if inspect_rec is not None and isinstance(inspect_rec.get("Size"), int):
                size_bytes = max(0, int(inspect_rec["Size"]))
            if size_bytes == 0:
                size_bytes = _parse_size_bytes(row.get("Size"))
            unique_shared = unique_sizes.get(_short_image_id(iid))
            if unique_shared is None:
                without_unique += 1
            else:
                # The CLI rounds its sizes; never report more than the full image.
                unique_bytes, shared_bytes = unique_shared
                size_bytes = min(unique_bytes, size_bytes) if size_bytes else unique_bytes
                if shared_bytes > 0:
                    reason = (
                        f"{reason}; {format_bytes(shared_bytes)} more is shared with "
                        "other images"
                    )

            created_raw = row.get("CreatedAt") or (
                inspect_rec.get("Created") if inspect_rec is not None else ""
            )
            age_days = _parse_timestamp_age_days(created_raw, ctx.now)

            usable_refs = [r for r in refs if r and r != "<none>:<none>"]
            primary_ref = usable_refs[0] if usable_refs else (iid or key)
            virtual_path = f"//docker/image/{_safe_virtual_segment(primary_ref)}"
            undo_hint = f"docker pull {usable_refs[0]}" if usable_refs else ""

            items.append(
                Item(
                    id=make_item_id("docker", "image", virtual_path),
                    provider="docker",
                    kind="image",
                    path=virtual_path,
                    size_bytes=size_bytes,
                    age_days=age_days,
                    owner=owner,
                    cls=cls,
                    verdict=Verdict.KEEP,
                    reason=reason,
                    action=ActionSpec(ActionKind.REPORT),
                    undo=undo_hint,
                    category="docker",
                )
            )

        if without_unique > 1:
            ctx.warnings.append(
                f"docker: unique size not available for {without_unique} images; "
                "their sizes may count shared layers twice"
            )

        # Parse system df verbose / summary data for volume sizes and build cache.
        df_volume_sizes: dict[str, int] = {}
        build_cache_entries: list[dict[str, Any]] = []
        summary_cache_row: dict[str, Any] | None = None
        df_has_images = len(images_by_id) > 0

        if df_rows:
            if len(df_rows) == 1 and any(
                k in df_rows[0] for k in ("Images", "Containers", "Volumes", "BuildCache")
            ):
                verbose_obj = df_rows[0]
                if isinstance(verbose_obj.get("Images"), list) and verbose_obj["Images"]:
                    df_has_images = True
                for vrow in verbose_obj.get("Volumes", []) or []:
                    if isinstance(vrow, dict):
                        vname = str(vrow.get("Name", "")).strip()
                        if vname:
                            usage = vrow.get("UsageData")
                            if isinstance(usage, dict) and isinstance(usage.get("Size"), int):
                                df_volume_sizes[vname] = max(0, int(usage["Size"]))
                            else:
                                df_volume_sizes[vname] = _parse_size_bytes(vrow.get("Size"))
                raw_bc = verbose_obj.get("BuildCache")
                if isinstance(raw_bc, list):
                    build_cache_entries = [e for e in raw_bc if isinstance(e, dict)]
            else:
                for srow in df_rows:
                    rtype = str(srow.get("Type", "")).strip().lower()
                    if rtype == "build cache":
                        summary_cache_row = srow
                    elif rtype == "images" and int(str(srow.get("TotalCount", "0")) or "0") > 0:
                        df_has_images = True

        # 3. Volumes (D4): always authored and report only, whatever the label
        for row in vol_rows or ():
            vname = str(row.get("Name", "")).strip()
            if not vname:
                continue
            inspect_rec = inspect_map.get(vname)
            labels = _parse_labels(row.get("Labels"))
            labels.update(_extract_inspect_labels(inspect_rec))
            _, owner = _matches_run_ownership(
                labels, run_owner=run_owner, run_item=run_item
            )

            size_bytes = 0
            if inspect_rec is not None:
                usage = inspect_rec.get("UsageData")
                if isinstance(usage, dict) and isinstance(usage.get("Size"), int):
                    size_bytes = max(0, int(usage["Size"]))
            if size_bytes == 0:
                size_bytes = df_volume_sizes.get(vname, 0)
            if size_bytes == 0:
                size_bytes = _parse_size_bytes(row.get("Size"))

            created_raw = (
                inspect_rec.get("CreatedAt") if inspect_rec is not None else ""
            ) or row.get("CreatedAt", "")
            age_days = _parse_timestamp_age_days(created_raw, ctx.now)

            virtual_path = f"//docker/volume/{_safe_virtual_segment(vname)}"
            items.append(
                Item(
                    id=make_item_id("docker", "volume", virtual_path),
                    provider="docker",
                    kind="volume",
                    path=virtual_path,
                    size_bytes=size_bytes,
                    age_days=age_days,
                    owner=owner,
                    cls=Cls.AUTHORED,
                    verdict=Verdict.KEEP,
                    reason=_REPORT_ONLY_REASON,
                    action=ActionSpec(ActionKind.REPORT),
                    undo="",
                    category="docker",
                )
            )

        # 4. Build cache (D5)
        if not build_cache_entries and summary_cache_row is not None:
            total_count = int(str(summary_cache_row.get("TotalCount", "0")) or "0")
            if total_count > 0:
                du_rows, du_err = self._run_json_cmd(
                    ctx, ["docker", "buildx", "du", "--format", "{{json .}}"]
                )
                if du_err is None and du_rows:
                    build_cache_entries = du_rows

        bc_total_bytes = 0
        bc_reclaimable_bytes = 0
        bc_held_bytes = 0
        bc_oldest_age = 0.0

        if build_cache_entries:
            ages: list[float] = []
            for entry in build_cache_entries:
                sz = entry.get("SizeBytes")
                entry_size = (
                    max(0, int(sz))
                    if isinstance(sz, int) and not isinstance(sz, bool)
                    else _parse_size_bytes(entry.get("Size"))
                )
                bc_total_bytes += entry_size
                in_use = bool(entry.get("InUse", False))
                if in_use:
                    bc_held_bytes += entry_size
                else:
                    bc_reclaimable_bytes += entry_size
                ts = entry.get("LastUsedAt") or entry.get("CreatedAt")
                if isinstance(ts, str) and ts.strip():
                    ages.append(_parse_timestamp_age_days(ts, ctx.now))
            bc_oldest_age = max(ages) if ages else 0.0
        elif summary_cache_row is not None:
            bc_total_bytes = _parse_size_bytes(summary_cache_row.get("Size"))
            bc_reclaimable_bytes = _parse_size_bytes(summary_cache_row.get("Reclaimable"))
            bc_held_bytes = max(0, bc_total_bytes - bc_reclaimable_bytes)

        if bc_total_bytes > 0 or build_cache_entries:
            free_str = format_bytes(bc_reclaimable_bytes)
            if bc_held_bytes > 0:
                hold_note = f"images still hold {format_bytes(bc_held_bytes)} of build cache"
            elif df_has_images:
                hold_note = "existing images still hold build cache references"
            else:
                hold_note = "no images still hold build cache layers"
            bc_reason = (
                f"{_REPORT_ONLY_REASON}; {hold_note}; "
                f"later owner-approved prune would free {free_str}"
            )
            items.append(
                Item(
                    id=make_item_id("docker", "build-cache", "//docker/build-cache"),
                    provider="docker",
                    kind="build-cache",
                    path="//docker/build-cache",
                    size_bytes=bc_total_bytes,
                    age_days=bc_oldest_age,
                    owner=run_owner,
                    cls=Cls.REGENERABLE,
                    verdict=Verdict.KEEP,
                    reason=bc_reason,
                    action=ActionSpec(ActionKind.REPORT),
                    undo="",
                    category="docker",
                )
            )

        return items


def get_provider() -> DockerProvider:
    """Factory used by dynamic provider discovery."""
    return DockerProvider()


__all__ = ["DockerProvider", "get_provider"]
