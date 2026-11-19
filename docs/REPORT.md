# Scan Report Schema (`docs/REPORT.md`)

`sweepsmith scan --json` emits a UTF-8 JSON object conforming to `schema_version = 1`.

## Top-level keys

| Key | Type | Description |
|---|---|---|
| `schema_version` | `integer` | Report schema version (currently `1`). |
| `generated_at` | `string` | UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `roots` | `array[string]` | Scanned root paths supplied via `--root`, `machine.toml`, or working directory. |
| `warnings` | `array[string]` | Non-fatal warnings encountered during rule loading, config validation, or scanning (for example an ignored `.sweepsmith.toml`). |
| `summary` | `object` | Aggregate item and byte counts across the entire scan. |
| `totals_by_category` | `object` | Map from category name to bucket totals. |
| `totals_by_class` | `object` | Map from safety class name to bucket totals. |
| `items` | `array[object]` | Detailed per-item records sorted deterministically by provider, path, and id. |

## `summary` keys

| Key | Type | Description |
|---|---|---|
| `total_items` | `integer` | Total number of items returned across all providers. |
| `total_bytes` | `integer` | Sum of `size_bytes` across all items. |
| `candidate_items` | `integer` | Number of items with `verdict = "candidate"`. |
| `candidate_bytes` | `integer` | Sum of `size_bytes` for candidate items. |
| `keep_items` | `integer` | Number of items with `verdict = "keep"`. |
| `keep_bytes` | `integer` | Sum of `size_bytes` for kept items. |
| `unsure_items` | `integer` | Count of kept items whose `reason` begins with `"unsure:"`. |

## Bucket objects (`totals_by_category` and `totals_by_class`)

Every bucket under `totals_by_category` (`deps/build`, `caches`, `temp`, `logs`, `worktrees`, `docker`, `models`, `other`) and `totals_by_class` (`regenerable`, `authored`, `foreign`, `unknown`) contains:

| Key | Type | Description |
|---|---|---|
| `count` | `integer` | Total items in this bucket. |
| `bytes` | `integer` | Total `size_bytes` in this bucket. |
| `candidate_count` | `integer` | Items with `verdict = "candidate"` in this bucket. |
| `candidate_bytes` | `integer` | Sum of `size_bytes` for candidates in this bucket. |
| `keep_count` | `integer` | Items with `verdict = "keep"` in this bucket. |
| `keep_bytes` | `integer` | Sum of `size_bytes` for kept items in this bucket. |

## `items[]` keys

| Key | Type | Description |
|---|---|---|
| `id` | `string` | Deterministic 16-hex-character identifier derived from provider, kind, and path/reference. |
| `provider` | `string` | Provider name that discovered the item (for example `"fs"`). |
| `kind` | `string` | Granular kind (for example `"deps"`, `"build"`, `"caches"`, `"temp"`, `"scratch"`, `"logs"`, `"symlink"`, `"other"`). |
| `category` | `string` | Report category (`"deps/build"`, `"caches"`, `"temp"`, `"logs"`, `"worktrees"`, `"docker"`, `"models"`, `"other"`). |
| `path` | `string` | Filesystem path or provider object reference. |
| `size_bytes` | `integer` | Measured size in bytes (`0` when unmeasured, unsure, or unfollowed symlink). |
| `age_days` | `number` | Age in days computed from the newest mtime of the item and any required marker files. |
| `owner` | `string \| null` | Configured owner name (from `machine.toml` `temp_prefixes` or `.sweepsmith.toml`), or `null`. |
| `cls` | `string` | Safety class: `"regenerable"`, `"authored"`, `"foreign"`, or `"unknown"`. |
| `verdict` | `string` | Engine decision: `"candidate"` or `"keep"`. |
| `verdict_label` | `string` | Combined display verdict, e.g. `"keep (unsure: lsof exited with status 1)"`. |
| `reason` | `string` | Explanation for the verdict (for example `"stale and unused"`, `"kept by .sweepsmith.toml"`, or `"unsure: ..."`). |
| `rule_id` | `string \| null` | Matching rule `id`, or `null` for prefix/repo-output/symlink items. |
| `action` | `object` | Planned action descriptor: `{"kind": "rmtree" \| "command" \| "quarantine" \| "report", "argv": [...]}`. |
| `undo` | `string` | Recovery or rebuild hint (for example `"npm ci"`). |
