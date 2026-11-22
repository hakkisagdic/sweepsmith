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
| `totals_by_owner` | `object` | Map from owner label (or `"unattributed"` when an item has no owner) to bucket totals, sorted by `candidate_bytes` descending then owner name (`{}` when there are no items). |
| `report_only` | `object` | Count and byte total (`{"count": integer, "bytes": integer}`) across kept items whose `reason` marks them report-only (including machine `report_only` globs, which apply to `provider = "fs"` items; `docker`, `models`, and `git` providers ignore machine `report_only` globs). |
| `timings_seconds` | `object` | Map from provider name (for example `"docker"`, `"fs"`, `"git"`, `"models"`, `"processes"`) to elapsed scan duration in seconds (rounded to 3 decimal places). |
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
| `not_scanned` | `integer` | Count of unvisited top-level scan paths skipped when `--budget-seconds` expires (`0` when complete or unset). |

## Bucket objects (`totals_by_category`, `totals_by_class`, and `totals_by_owner`)

Every bucket under `totals_by_category` (`deps/build`, `caches`, `temp`, `logs`, `worktrees`, `docker`, `models`, `other`), `totals_by_class` (`regenerable`, `authored`, `foreign`, `unknown`), and `totals_by_owner` (arbitrary owner keys from `machine.toml` `temp_prefixes`, `.sweepsmith.toml` `owner`, or proven provider labels such as `"job <id>"` and `"worktree <name>"`, plus `"unattributed"` for items with `null`/blank owner; not pre-seeded, so `{}` on an empty scan, and sorted deterministically by `candidate_bytes` descending then key name) contains:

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
| `kind` | `string` | Granular kind (for example `"deps"`, `"build"`, `"caches"`, `"temp"`, `"scratch"`, `"logs"`, `"symlink"`, `"orphan"`, `"runaway"`, `"dev-server"`, `"other"`). |
| `category` | `string` | Report category (`"deps/build"`, `"caches"`, `"temp"`, `"logs"`, `"worktrees"`, `"docker"`, `"models"`, `"other"`). |
| `path` | `string` | Filesystem path or provider object reference. |
| `size_bytes` | `integer` | Measured size in bytes (`0` when unmeasured, unsure, or unfollowed symlink). |
| `age_days` | `number` | Age in days computed from the newest mtime of the item and any required marker files. |
| `activity_days` | `number \| null` | Project/unit activity age in days (newest of git commit time and non-artifact file mtime, rounded to 3 decimal places), or `null` when untiered, not applicable, or unknown. |
| `tier` | `string \| null` | Activity tier (`"cache"`, `"build-other-config"`, or `"deps-build"`) for repo-bound rules, or `null` for untiered items. |
| `owner` | `string \| null` | Configured owner name (from `machine.toml` `temp_prefixes`, `.sweepsmith.toml`, or job/worktree ownership proof), or `null`. |
| `cls` | `string` | Safety class: `"regenerable"`, `"authored"`, `"foreign"`, or `"unknown"`. |
| `verdict` | `string` | Engine decision: `"candidate"` or `"keep"`. |
| `verdict_label` | `string` | Combined display verdict, e.g. `"keep (unsure: lsof exited with status 1)"`. |
| `reason` | `string` | Explanation for the verdict (for example `"stale and unused"`, `"kept by .sweepsmith.toml"`, or `"unsure: ..."`). |
| `rule_id` | `string \| null` | Matching rule `id`, or `null` for prefix/repo-output/symlink items. |
| `action` | `object` | Planned action descriptor: `{"kind": "rmtree" \| "command" \| "quarantine" \| "report", "argv": [...]}`. |
| `undo` | `string` | Recovery or rebuild hint (for example `"npm ci"` or `"cannot be undone; confirm required"`). |
| `process` | `object` (optional) | Present on `provider = "processes"` findings; carries exact identity and runtime metrics re-checked by `sweepsmith stop-process`. |

## Process item extension (`items[].process`)

Items emitted by `provider = "processes"` use `cls = "unknown"`, `category = "other"`, `kind` in `{"orphan", "runaway", "dev-server"}`, `path = "//process/<pid>"`, `size_bytes = rss_kb * 1024`, and `undo = "cannot be undone; confirm required"`. Candidate items carry `action = {"kind": "command", "argv": ["sweepsmith", "stop-process", "--pid", "<pid>"]}`; non-candidates carry `{"kind": "report", "argv": []}`.

| Key | Type | Description |
|---|---|---|
| `pid` | `integer` | Process identifier (`> 1`). |
| `ppid` | `integer` | Parent process identifier (`1` for reparented orphans). |
| `start` | `string` | Exact start timestamp from `ps -o lstart=` (re-checked before `stop-process` signals). |
| `elapsed_s` | `number` | Process wall-clock age in seconds. |
| `cpu_pct` | `number` | Lifetime CPU percentage (`100 * cputime / elapsed`). |
| `cpu_now_pct` | `number \| null` | Sampled CPU percentage across the two-pass window, or `null` when not sampled. |
| `rss_kb` | `integer` | Resident set size in KiB. |
| `tty` | `string` | Controlling terminal (`"??"` when detached). |
| `command` | `string` | Redacted command line (no environment variables; secret tokens replaced with `<redacted>`). |
| `command_short` | `string` | Shortened redacted command line for human display. |
| `cwd` | `string \| null` | Working directory from `lsof -d cwd`, or `null` if unavailable. |
| `ports` | `array[integer]` | Sorted listening TCP ports from `lsof -iTCP -sTCP:LISTEN`. |
| `kind` | `string` | Primary process finding kind: `"orphan"`, `"runaway"`, or `"dev-server"`. |
| `owner` | `string \| null` | Proven owner label (`"job <id>"`, `"launchd <label>"`, `"worktree <name>"`, `"project <name>"`, `"session <id>"`), or `null`. |
| `owner_state` | `string` | Ownership state: `"running"`, `"finished"`, `"removed"`, `"exists"`, `"unsure"`, or `"unknown"`. |
| `flags` | `array[string]` | State flags from `{"orphan", "runaway", "idle-dev-server", "owned-running", "unknown-owner", "recent"}`. |

## Exit codes

`sweepsmith scan` exits with:

| Code | Meaning |
|---|---|
| `0` | Scan completed (or partial scan under `--budget-seconds` without `--fail-on-partial`, and `summary.candidate_bytes` is within `--fail-over-gb`, if set). |
| `2` | Invalid CLI arguments (for example `--jobs` `< 1` or non-integer, or `--budget-seconds` / `--fail-over-gb` `<= 0`, non-numeric, `NaN`, or `inf`). |
| `3` | `summary.candidate_bytes` is strictly greater than `N * 1024**3` when `--fail-over-gb N` is set (report is still written to stdout and `--save`, with one summary line on stderr). |
| `5` | Scan exceeded `--budget-seconds` leaving `summary.not_scanned > 0` and `--fail-on-partial` is set (partial report is still written to stdout and `--save`, with one summary line on stderr). |

## Plan schema

`sweepsmith plan --json` emits a read-only UTF-8 JSON object (`schema_version = 1`; no changes are made on disk) containing only items with `verdict = "candidate"` and `str(action.kind) != "report"`, after applying optional `--category`, `--min-age-days`, and `--min-size-mb` filters, sorted by `size_bytes` descending (ties broken by `path` and `id`).

| Key | Type | Description |
|---|---|---|
| `schema_version` | `integer` | Plan schema version (currently `1`). |
| `generated_at` | `string` | UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `plan` | `array[object]` | Filtered candidate item records (`Item.to_dict()` schema, including provider extensions such as `process` or git worktree fields). |
| `total_bytes` | `integer` | Sum of `size_bytes` across all items in `plan`. |
| `total_items` | `integer` | Number of items in `plan`. |

## Review schema

`sweepsmith review --json` emits a read-only UTF-8 JSON object (`schema_version = 1`; nothing is deleted or moved, and entries never carry an `action`) listing untracked, non-ignored git entries classified as `"junk"` or `"work"`.

> **Privacy / local-only warning:** Untracked file and folder names can contain sensitive or personal information. Keep `sweepsmith review` output local and never log, commit, or upload it to a public place.

### Top-level keys (`review`)

| Key | Type | Description |
|---|---|---|
| `schema_version` | `integer` | Review schema version (currently `1`). |
| `generated_at` | `string` | UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `repos_scanned` | `integer` | Number of git repositories discovered and inspected (`0` when none are found). |
| `entries` | `array[object]` | Untracked, non-ignored entries sorted by `repo`, class (`junk` before `work`), `size_bytes` descending, and `path`. |
| `totals` | `object` | Aggregate byte counts: `{"junk_bytes": integer, "work_bytes": integer}`. |

### `entries[]` keys

| Key | Type | Description |
|---|---|---|
| `repo` | `string` | Filesystem path to the enclosing git repository or linked worktree. |
| `path` | `string` | Repository-relative path returned by `git status --porcelain=v1 -z --ignored=no -unormal` (trailing `/` retained for directory entries). |
| `class` | `string` | `"junk"` if matching built-in junk patterns (`*.log`, `*.orig`, `*.rej`, `*.tmp`, `*.swp`, `*.bak`, `.DS_Store`, directories named `tmp`, `shots`, `.shots`, `judge`, `screenshots`, or names ending in `" 2"` / `" 2.ext"`), otherwise `"work"`. |
| `size_bytes` | `integer` | Measured size in bytes from `du -skP` (`kb * 1024`), or `0` on measurement error. |
| `age_days` | `number` | Days since the entry's `lstat` mtime (for directories, the directory's own mtime is used). |

Tool folders `.claude`, `.kiro`, `.polyctl`, and `agent-mail` are skipped by default; additional folder names or repo-relative subpaths can be appended via `review_skip = [...]` in `machine.toml`.
