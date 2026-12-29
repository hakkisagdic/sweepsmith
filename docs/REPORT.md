# Scan Report Schema (`docs/REPORT.md`)

`sweepsmith scan --json` emits a UTF-8 JSON object conforming to `schema_version = 1`.

## Top-level keys

| Key | Type | Description |
|---|---|---|
| `schema_version` | `integer` | Report schema version (currently `1`). |
| `generated_at` | `string` | UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `roots` | `array[string]` | Scanned root paths supplied via `--root`, `machine.toml`, or working directory. |
| `warnings` | `array[string]` | Non-fatal warnings encountered during rule loading, config validation, or scanning (for example an ignored `.sweepsmith.toml`). A provider that raises is recorded as `provider_error: <name>: <ExceptionClass>` (no message text) and the scan goes on with the other providers; a LaunchAgents plist that cannot be parsed is skipped with `skipped unreadable plist: <path relative to home>`. Neither changes the exit code. |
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

## Sizes of shared data

- **Docker images**: `size_bytes` is the unique size from `docker system df -v`. Layers used by several images are not part of any image size; the `reason` names their size (`... more is shared with other images`), and the sum of the images is never above the space they really use. If Docker gives no unique sizes, the full image sizes are used and a `docker:` warning says that they may count shared layers twice.
- **Ollama models**: `size_bytes` is the size of the blobs that only this model uses, read from the manifests in `OLLAMA_MODELS` or `~/.ollama/models`. Blobs used by more than one model form one item, `//ollama/shared-blobs` (`kind = "shared-blobs"`), so the `models` total counts each blob once. If the store cannot be read completely, the sizes of `ollama list` are used and an `ollama:` warning says that they may count shared blobs more than once.
- **Hugging Face caches**: one item per cached repository. The files in `blobs/` count once in it; the links in `snapshots/` are not followed. When a scan root contains the cache, a cache rule or the `temp` rules can report the same folder in their own category as well, so add up the items of one category, not of all.

## Symbolic links outside the roots

Each symbolic link that points outside the scan roots is an item with `verdict = "keep"` and `reason = "symlink outside root"` in the JSON and NDJSON output. The text report replaces them with one line per root that holds their number. They are never followed or changed.

## Time limit of the in-use check

`--lsof-timeout SECONDS` or `lsof_timeout_seconds` in `machine.toml` sets how long each `lsof` call of the in-use check may take (1 to 600, default 10; the flag wins). A flag value outside the range exits with code 2; a machine value outside the range gives a warning and the default is used. `command_timeout_seconds` in `machine.toml` (same range and default) is the limit of every other command. When the `lsof` limit is reached, items that need the check are kept with `reason = "unsure: lsof did not answer in N s (timed out)"` and `warnings` holds one message. `plan --json` has no `warnings` key and prints that message on stderr.

## Excluded items (`--exclude-file`)

`scan`, `plan`, `apply` and `purge` accept `--exclude-file PATH`: one entry per line, `#` comments and blank lines ignored. An entry without `/` is a name and matches any path segment with that name; an entry with `/` (or `~`) is a path and matches that path and everything under it; a trailing `*` makes the entry a prefix. A missing or unreadable file exits with code 2.

A default list can be set with `exclude_file = "/path/to/deny.txt"` in `machine.toml` (`~` is expanded). The flag overrides the configured file. A configured file that is missing or unreadable exits with code 2 (fail closed); nothing is changed.

`apply` refuses any plan entry whose path (or its symlink-resolved path) matches the list, even one hand-written or taken from a saved scan made without the list: the result is `status = "skipped"` with `reason = "excluded by --exclude-file"`, nothing is moved, and (as for any skipped item) the exit code is `4`. `purge` leaves a quarantined entry whose `original_path` matches the list on disk and in the manifest (`status = "skipped"`, same reason); it stays restorable. `restore` is not affected by the list.

Matching folders are not descended and not sized. They appear as `verdict = "keep"` with `reason = "excluded by --exclude-file"` (`verdict_label = "keep (excluded by --exclude-file)"`, `size_bytes = 0`, `action.kind = "report"`), so they can never be candidates and `apply` never touches them. Items other providers produce under an excluded path are demoted to the same keep entry.

`timings_seconds` holds the per-provider wall time. Providers run concurrently, so the scan's wall time is close to the slowest provider rather than the sum.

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

## NDJSON stream (`scan --ndjson`)

`sweepsmith scan --ndjson` prints one compact JSON object per line instead of one large object, so scripts can read a big scan line by line. It cannot be combined with `--json` (exit `2`). `--save` still writes the normal JSON snapshot. There are three line types, always in this order:

| Line `type` | Count | Keys |
|---|---|---|
| `meta` | first line, once | `schema_version`, `generated_at`, `roots`, `warnings` |
| `item` | one per item, in report order | the same keys as one `items[]` entry above |
| `summary` | last line, once | `summary`, `totals_by_category`, `totals_by_class` (same values as the JSON report) |

A scan with no items emits exactly two lines (`meta`, `summary`).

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

## Apply, Restore & Purge

### `sweepsmith apply --json`

Dry-run by default; `--yes` quarantines eligible `regenerable` items (`rmtree` or `quarantine` action kinds) on the same filesystem volume.

| Key | Type | Description |
|---|---|---|
| `dry_run` | `boolean` | `true` unless `--yes` was passed. |
| `quarantine_dir` | `string` | Path to `<state-dir>/quarantine`. |
| `max_gb` | `number` | Per-run byte cap in GiB (default `60.0`). |
| `max_bytes` | `integer` | Per-run byte cap (`round(max_gb * 1024**3)`). |
| `stopped_by_max_gb` | `boolean` | `true` if applying further items would exceed `max_bytes`. |
| `moved_count` | `integer` | Count of items moved (or previewed in dry-run). |
| `skipped_count` | `integer` | Count of skipped/refused items. |
| `moved_bytes` | `integer` | Freshly measured bytes moved (or previewed in dry-run). |
| `warnings` | `array[string]` | Non-fatal warnings from config, rule loading, or re-scan. |
| `results` | `array[object]` | Per-item records (`id`, `path`, `status`, `reason`, `size_bytes`, `rule_id`, `cls`, `action`, `rebuild`, `manifest_id`, `quarantine_path`). |

Exit codes for `apply`: `0` (no skipped items), `1` (lockfile held), `2` (invalid args or unreadable/invalid plan), `4` (partial: at least one item skipped).

### Quarantine Manifest (`<state-dir>/quarantine/manifest.jsonl`)

Append-only JSONL recording quarantine lifecycle events with `fsync`:

- **`quarantine`**: `event`, `id` (`<YYYYmmdd-HHMMSS>/<n>`), `original_path`, `quarantine_path`, `size_bytes`, `rule_id`, `item_id`, `kind`, `cls`, `action`, `time` (UTC ISO-8601), `rebuild`.
- **`restore`**: `event`, `id`, `original_path`, `quarantine_path`, `time`.
- **`purge`**: `event`, `id`, `original_path`, `quarantine_path`, `size_bytes`, `rule_id`, `time`, `older_than_hours`.

`<state-dir>/ledger.jsonl` also records one JSONL line (`kind` in `{"apply", "restore", "purge"}`) per action or refusal.

### `restore` and `purge` Exit Codes

| Command | `0` | `1` | `2` |
|---|---|---|---|
| `sweepsmith restore` | Restored cleanly | Refused (missing entry, target exists, missing parent, lock held, cross-volume) | Invalid or empty arguments |
| `sweepsmith purge` | Completed without refusals | Refused (lock held, `--dir` or entry path outside quarantine, symlink) | Disabled (`purge_enabled = false` without `--i-know-purge-deletes`) or invalid arguments |

## Suggestion list

`sweepsmith suggest --json` emits one object; the same object is kept in `<state-dir>/suggestions/current.json`.

| Key | Type | Description |
|---|---|---|
| `schema_version` | `integer` | `1`. |
| `list_id` | `string` | Eight hex digits made from the numbers, paths, file ids, commands and risks. Sizes and dates are not part of it. |
| `made_at` | `number` | Unix time at the start of the run. |
| `lines` | `array[object]` | The suggestions, see below. |
| `left` | `array[object]` | What was proposed but not offered: `{"what", "reason", "count"}` (a group has one row per reason, `what` is its first path). |
| `trash_bytes` | `integer \| null` | Size of the Trash, `null` when it cannot be read. |
| `processes` | `array[object]` | Stray processes (`pid`, `bytes`, `command`). For reading only; nothing stops them. |
| `large` | `array[object]` | The largest folders Mole named that are not suggestions (`path`, `bytes`). |
| `notes` | `array[string]` | Sources that could not be used, and warnings. |

`lines[]`: `number`; `kind` (`cache`, `deps`, `build`, `worktree`, `clone`, `test-temp`, `temp`, `run-folder`, `leftover`, `model`, `docker-image`, `docker-cache`, `container`, `simulator`, `backup`, `app`, `tool`, `dotfile`, `logs`, `branch`, `job`, `download`, `other`); `names`; `where`; `members` (`path`, `dev`, `ino`, `is_dir`); `commands` (for things that do not go to the Trash); `frees` and `shared` in bytes; `last_used` (newest access or change time of the files inside, or `null`); `risk` (`safe` or `ask`); `group` (`main` or `low`); `unsure` (the check that got no answer); `back` (how it is made again, when known); `sources` (`scan`, `mac`, `inventory`, `mole`); `recheck_by_scan`; `key` (what a refusal is remembered by).

`frees` counts the blocks that only the members hold. On APFS the private size and the clone id of each file come from `getattrlist`; when every clone of a file is a member, its blocks count once. A hard link counts when all its names are members. For a line with `commands` it is the size its source gave, so an upper limit.

Exit codes of `suggest`: `0`; `2` for settings that are not understood, an unreadable exclude file or an unreadable list of refusals.

Exit codes of `answer`: `0` everything approved was moved (or would be, without `--yes`); `1` the answer was not used (another or an old list, an unknown number, no `trash_cmd`, a run in progress); `2` settings; `4` at least one path stayed, with its reason. Each answer is a line in `<state-dir>/suggestions/answers.jsonl`, each refusal one in `declined.jsonl`.

## Inventory files

`suggest_inventories` (or `--inventory FILE`) names JSON files other tools write:

```json
{
  "generated": "2026-01-04T05:45:00Z",
  "candidates": [
    {
      "kind": "app",
      "name": "Example Player",
      "path": "/Applications/Example Player.app",
      "size_bytes": 512000000,
      "last_used": "2025-08-02T10:00:00Z",
      "reinstall": "brew install --cask example-player",
      "remove": "brew uninstall --cask example-player",
      "risk": "medium",
      "recommendation": "remove"
    }
  ]
}
```

- `generated` is required; a file older than nine days is not used.
- `kind` is one of the kinds above, or a name that `[suggest_inventory_kinds]` maps to one; anything else is `other`.
- `remove` empty: the path itself moves to the Trash. A command whose program has `trash` in its name: the absolute paths it names move (not `path`). Any other command: the line shows it and `answer` never runs it.
- `reinstall` empty, or starting with `none` or `yok`: nothing brings it back, so it is not suggested, unless `risk` is `low` and `recommendation` is `remove`.
- `worktree`: suggested only with `risk` `low` and `recommendation` `remove`, and only while the checkout holds no uncommitted and no ignored file that a tool cannot rebuild: `git worktree remove` deletes ignored files for good.
- Only a rebuilt kind with `risk` `low`, `recommendation` `remove` and no command can be called safe.
