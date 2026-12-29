# sweepsmith

Policy-driven workspace scanner for developer machines running multiple coding agents.

It never deletes what you or your agents wrote. It identifies what a tool can rebuild, marks authored or uncertain items to keep, and reports everything in text or JSON before any action is ever taken.

## Install

Install the current `main` from GitHub with uv:

```bash
uv tool install git+https://github.com/hakkisagdic/sweepsmith
```

From PyPI (after the first release):

```bash
pip install sweepsmith
```

## Design principles

- **Zero external dependencies**: built purely on the Python 3.12+ standard library.
- **Read-only by default**: `sweepsmith scan`, `plan`, `review`, and `apply` (without `--yes`) inspect roots without modifying files, timestamps, or repositories.
- **Safety classes**:
  - `regenerable`: dependency folders, build outputs, and caches that tools can rebuild.
  - `authored`: logs, scratch folders, or user artifacts that are never deleted automatically.
  - `foreign`: items owned by another user, session, or unlabelled external source.
  - `unknown`: anything unclassified, treated safely as keep.
- **Unsure means keep**: if `lsof` or `du` fails or times out, affected paths become `keep (unsure: <reason>)`. On a busy machine give `lsof` more time with `--lsof-timeout SECONDS` (`scan`, `plan`, `apply`) or `lsof_timeout_seconds = 60` in `machine.toml` (1 to 600, default 10; the flag wins). `command_timeout_seconds` (same range and default) is the limit of every other command, such as `du` on a folder with many files.
- **In use means used**: a folder is in use when a process stands in it or below it, names it on its command line, or holds a file in it open. A process that stands in a folder above counts only inside the same project (a dev server uses the project's `node_modules`); it never holds a run folder or a worktree. Candidates are checked a second time against a new process list at the end of the scan.
- **No unfinished work**: see [Folders moved as a whole](#folders-moved-as-a-whole).
- **Private state files**: saved scans, the free-space log and the alarm state are created readable by the owner only (new folders `0700`, files `0600`).
- **Protected paths**: dotfiles, credentials, `.git`, `.env*`, and system keychains are never candidates.

## Folders moved as a whole

Authored folders (run folders, scratch, logs) and temp folders matched by a `temp_prefixes` name are looked through before they can be candidates. Any of these keeps the folder:

- a repository inside, at any depth, with uncommitted, staged or untracked changes, ignored files that no tool rebuilds, a stash, a commit that was not pushed, or a commit, branch or tag that is not in the default branch (a commit left only in the reflog counts too, so an amended or rebased commit and a fetched branch keep it as well);
- a repository with files that git was told not to compare (`--skip-worktree`, `--assume-unchanged`), or with the repository of a submodule in it;
- a repository that other worktrees are linked to, a linked worktree (it is an item of its own), or a bare repository;
- a configured root, a protected path, the state folder or an excluded path inside;
- anything inside that is newer than the rule's `min_age_days`, or that changed while the scan ran;
- a backslash, a control character or bytes that are not UTF-8 in its path, because `lsof` writes such names differently;
- anything that cannot be read (`unsure: ...`), including a repository without a remote default branch.

A `git clone --shared` copy that holds no object of its own cannot lose a commit, so only its changed files count. Folders of a test framework (`pytest-of-*` and the like) are rebuilt by running the tests and are not looked through.

## Rules & Activity Tiers

Repo-bound filesystem rules in `src/sweepsmith/rules/default.toml` use `tier` and the `git_ignored` proof so recently active repositories keep their build outputs and dependencies while inactive repositories lose regenerable artifacts:

- **Tiers**:
  - `cache`: `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.turbo`, `.gradle`
  - `build-other-config`: `build`/`dist`, `target`, `.next`, `bin`/`obj` (`.NET`)
  - `deps-build`: `node_modules`, `.venv`/`venv`, `.terraform`
- **`git_ignored` proof**: inside a git repository, artifacts must pass read-only `git check-ignore -q` (tracked or unignored folders are kept with `not git-ignored`). Outside a git repository, the proof is vacuous and activity uses the directory's non-artifact file mtimes.
- **Activity bands** (flat keys in `~/.config/sweepsmith/machine.toml`, defaults `hot_hours = 3.0`, `warm_days = 3`, `idle_days = 14`):
  - **Hot** (`<= hot_hours`): keep all tiered items.
  - **Warm** (`< warm_days`): only `cache` is eligible; `build-other-config` and `deps-build` are kept (`active (...)`).
  - **Cool** (`warm_days` .. `< idle_days`): `cache` and `build-other-config` are eligible; `deps-build` is kept (`active (...)`).
  - **Cold** (`>= idle_days`): all tiers are eligible. Rule `min_age_days` and `min_size_mb` thresholds still apply afterwards.
- **Fail-closed safety**: if git metadata cannot be read, the scan budget expires, or the non-artifact walk exceeds 20,000 entries, the item is kept as `unsure: activity unknown`.
- **Untiered rules** (home-level caches, scratch, logs, worktrees) are unchanged and emit `tier = null` and `activity_days = null`.

## Usage

```bash
sweepsmith scan --root /path/to/workspace
sweepsmith scan --root /path/to/workspace --json
sweepsmith scan --root /path/to/workspace --ndjson  # one JSON object per line: meta, items, summary
sweepsmith scan --root /path/to/workspace --jobs 3 --budget-seconds 900 --fail-on-partial
sweepsmith scan --root /path/to/workspace --fail-over-gb 10

# Keep private folders out of the scan (names, path prefixes, trailing * = prefix; # comments)
sweepsmith scan --root /path/to/workspace --exclude-file /path/to/deny.txt

# Read-only dry-run plan of actionable candidates (no changes are made)
sweepsmith plan --root /path/to/workspace
sweepsmith plan --root /path/to/workspace --category caches --min-size-mb 100 --min-age-days 14
sweepsmith plan --root /path/to/workspace --json

# Read-only review of untracked, non-ignored files in git repos (output stays local; filenames may be sensitive)
sweepsmith review --root /path/to/workspace
sweepsmith review --root /path/to/workspace --json

# Re-verify a JSON plan (dry-run by default; --yes quarantines on the same volume)
sweepsmith apply --plan plan.json --root /path/to/workspace
sweepsmith apply --plan plan.json --root /path/to/workspace --yes --max-gb 60

# Restore a quarantined entry by manifest id (<YYYYmmdd-HHMMSS>/<n>) or original path
sweepsmith restore 20261122-050000/1

# Permanently purge expired entries inside quarantine (disabled by default; requires purge_enabled = true or --i-know-purge-deletes)
sweepsmith purge --older-than-hours 48 --i-know-purge-deletes
```

The text report counts symbolic links that point outside the scan roots in one line per root; `--json` and `--ndjson` list each one. They are never followed or changed.

Sizes of Docker images and Ollama models are what removing that one image or model would free; [docs/REPORT.md](docs/REPORT.md#sizes-of-shared-data) explains how shared data is counted.

## What is only on this disk (`clones`)

Before a clone can leave the disk, everything in it has to be somewhere else. `sweepsmith clones` looks at every git clone, bare clone, linked checkout and loose folder below the roots and writes one tab-separated list. It is read-only: no fetch, no lock, no change; it asks each origin once for its refs (`git ls-remote`).

```
sweepsmith clones --root ~/Projects --ours my-account --out ~/clones.tsv
sweepsmith clones --root ~/Projects --out ~/clones.tsv --no-sizes --budget-seconds 600   # least disk load
```

`--repos-in PATH` looks for clones in a folder without naming anything else in it (for a personal one). `--keep-remote owner/name` keeps every clone of a repository, and `--named-in PATH` counts a clone as used when the settings of another program (a file, or a folder of them) name it.

Each line has one suggestion, the most careful one that any finding asks for:

- **can go**: everything is on origin right now. Remembered remote branches do not count as proof.
- **push first**: commits, branches, tags, other refs, a stash, changed or new files are only here, or the origin has moved on since the last fetch.
- **ask**: files with keys, ignored data files, no origin (or one on this disk), own work in someone else's repository, submodules, git-lfs, files git was told to hide, or a folder that is in no repository.
- **keep**: a running process, a scheduled job, a shell setting, a linked command, an installed tool or a container uses it; it was worked on in the last `--active-days` (default 7); it is locked, in the middle of a merge, lends its objects, or is on your list (`never_suggest`, `protected`, `exclude_file`); or git or the origin gave no answer.

Files that are only here get lines of their own under their clone, those with keys first. The list holds paths, counts and sizes, never contents, and a login in a remote address is left out. The first column is empty: it is for your answer.

## Suggestions a person can answer (`suggest`, `answer`)

`scan` and `plan` speak to scripts. `sweepsmith suggest` speaks to the owner of the machine: a numbered list of at most ten lines, in English or Turkish (`--lang tr`), that can be sent as a message and answered with "1, 3, 5".

```text
Clean-up suggestions, list 1f0c5a7e: 3 lines, up to 9.4 GB back once the Trash is emptied. Until then what was moved can be put back.
1. Homebrew cache (~/Library/Caches/Homebrew): 6.1 GB back, last used 12 Dec. Without it: the app builds it again, slower the first time. Safe.
2. Data of the removed app com.example.player (~/Library): 3.1 GB back, last used 2 Aug. Without it: its settings are gone if you install it again. Your call.
3. Copies Chrome made of itself (16) (…/X/com.google.Chrome.code_sign_clone): 210 MB back (26.4 GB is shared, not freed), last used 28 Dec. Without it: the browser makes a new one when it needs it. Safe.
Not suggested: 41. Trash: 12.0 GB. Stray processes: 3, 1.2 GB of memory (not stopped).
Which ones should go? Example: "1, 3". For one you never want to see again: "not 2".
```

```bash
sweepsmith suggest --lang tr                      # the list; asks nothing, removes nothing
sweepsmith suggest --full                         # every line, its command, and what was left out and why
sweepsmith answer 1f0c5a7e --approve "1, 3" --decline "2"          # a trial
sweepsmith answer 1f0c5a7e --approve "1, 3" --decline "2" --yes    # acts
sweepsmith answer --allow-again NAME              # forget a refusal
```

- **Real gain.** The number is what only these files hold. Blocks shared with an APFS clone or a hard link elsewhere are shown apart, because removing one copy does not free them. Local snapshots are not looked at: they can hold space longer.
- **Safe or your call.** "Safe" means: a tool or an app builds it again, everything was measured, and nothing has it open. One unanswered check is enough to make it "your call". What cannot go to the Trash (a Docker image, a brew package) is never "safe"; `answer` prints its command and does not run it.
- **Small gains** (below `suggest_low_gain_gb`, default 1) become one line per kind, after the others.
- **An answer belongs to one list.** It names the list's id. Only the last list takes answers, for `suggest_valid_days` (default 7); until it is answered, `suggest` shows the same list again (`--new` makes a new one). Before anything moves, each path is judged again: the same folder, still not in use, nothing written since the list, no unfinished work and no key inside.
- **Refused lines** are remembered and not suggested again.
- **Never suggested**, whoever proposes it: keys, password stores and `.env` files; conversations of coding agents, chat apps and mail; Documents, Downloads, Photos and the other personal folders; whole system folders; Docker volumes; anything an inventory calls the only copy; the paths and names in `never_suggest`, `protected` and `exclude_file` (a name also covers a model, an image or a branch that is called so). A folder with one of these inside stays too. `suggest` stops with exit code 2 when `machine.toml` has a key or a value it does not understand, so that a misspelled `never_suggest` cannot go unnoticed.

Where the suggestions come from: the normal scan (`--rules` can be repeated); on a Mac also app caches, the user's temp folder, copies browsers make of themselves, data of removed apps and idle iOS simulators; JSON inventories of your own tools ([format](docs/REPORT.md#inventory-files)); and the preview list of [Mole](https://github.com/tw93/mole), a separate program. With `mole_preview = true` Sweepsmith runs `mo clean --dry-run` for a new list. Every other command line of Mole is refused in code, also `--version` and `--help`: Mole deletes for good, and in version 1.25.0 `mo clean --help` starts to clean. What Mole or an inventory says is a claim: each path is measured and judged here.

```toml
trash_cmd = ["/usr/bin/trash"]          # the program that moves paths to the Trash (needed for --yes)
never_suggest = ["photos-archive*", "~/Work/only-copy"]
suggest_handled = ["~/.cache/uv"]        # another job cleans these already
suggest_inventories = ["~/reports/unused.json"]
suggest_language = "tr"
mole_preview = true

[suggest_inventory_kinds]                # names of your inventory -> kinds known here
"brew-formula" = "tool"
```

## Reversible Quarantine (`apply`, `restore`, `purge`)

- **`sweepsmith apply --plan <file|->`**: dry-run by default. Re-scans and re-verifies every planned entry right before moving (still exists, still a `regenerable` candidate with `rmtree`/`quarantine` action, not open in `lsof`, not a symlink, same volume). Atomically renames items into `<state-dir>/quarantine/<YYYYmmdd-HHMMSS>/<n>` without copying across volumes, appends `<state-dir>/quarantine/manifest.jsonl` and `<state-dir>/ledger.jsonl`, caps bytes moved per run with `--max-gb` (default `60`), and uses `<state-dir>/quarantine.lock` to prevent concurrent runs. Exit codes: `0` ok, `1` lock refused, `2` bad args/plan, `4` partial (one or more items skipped).
- **`sweepsmith restore <manifest-id|path>`**: renames a quarantined entry back to its original path when the target does not already exist and its parent directory is present (`0` ok, `1` refused, `2` bad args).
- **`--exclude-file` / `exclude_file`**: `scan`, `plan`, `apply` and `purge` all honour the list (flag first, else `exclude_file = "/path/to/deny.txt"` in `machine.toml`). `apply` skips excluded plan entries and `purge` leaves excluded quarantined originals in place; `restore` ignores the list. A configured but unreadable file exits `2`. See `docs/REPORT.md`.
- **`sweepsmith purge --older-than-hours 48`**: permanently removes entries strictly inside `<state-dir>/quarantine` older than the threshold (`48` h default) and records purge entries in `manifest.jsonl` and `ledger.jsonl`. Disabled by default (exits `2` unless `purge_enabled = true` in `~/.config/sweepsmith/machine.toml` or `--i-know-purge-deletes` is passed).

See [docs/REPORT.md](docs/REPORT.md) for the full JSON report, plan, manifest, and ledger schemas.

## Agent factory use

An optional rule pack recognises leftovers of agent factories. It is never loaded by default; select it by name (a bare name without a path separator or `.toml` resolves to a bundled pack, anything else is a file path):

```
sweepsmith scan --rules agent-factory
sweepsmith plan --rules agent-factory
sweepsmith apply --rules agent-factory --plan plan.json
```

The pack has three rules:

- Test-framework temp folders (`pytest-of-*`, `vitest-*`, `jest_*`): `regenerable`, at least 2 days old, nothing open inside.
- Agent run artifacts: folders directly inside the roots listed in `factory_artifact_roots` that are at least 14 days old and hold no unfinished work. Class `authored`: `scan` and `plan` list them, `apply` never moves them. Move the listed folders yourself, for example to the Trash.
- Worktrees of merged branches have no rule here: the git provider already judges them (merged, pushed, clean, 24 h evidence) and reports them itself, also inside a run root. `apply` does not move worktrees either.

`factory_artifact_roots` has no default. Set it in `machine.toml`; the roots must lie inside the scan roots:

```toml
roots = ["<factory state folder>"]
factory_artifact_roots = ["<factory state folder>/runs"]
```

Without it the run-artifact rule yields no candidates and scan prints a warning saying so. An item with an open file is kept. A broken or unknown `--rules` value exits with status 2.

## Yedek saklama (backup retention)

An optional pack reports backup copies beyond a retention policy. It only reports: no delete action exists, and moving files is up to the caller.

```
sweepsmith scan --rules backup-retention
```

Rules can carry an optional `keep` field: `keep = { group = "source", newest = 1, daily = 0, weekly = 0, verify = "none|sqlite|gzip" }`. Copies are grouped per source file (same folder, file name without `.bak`, `.bak-*`, `.bak.*`, `.orig` and `-YYYYMMDD[-HHMMSS]`). In each group the newest `newest` copies are always kept, plus the newest copy of each of the last `daily` days and `weekly` ISO weeks (UTC). The rest are candidates, still subject to `min_age_days`. A group whose source cannot be derived, or in which no kept copy passes `verify` (sqlite: read-only `PRAGMA integrity_check`; gzip: full read of the stream), yields no candidates. Files tracked or not ignored by git, and files in worktrees, are never candidates.

The pack has two rules: `bak-files` (newest copy per source, older than 14 days) and `db-dumps` (`*.db`, `*.sql.gz`, `*.dump`; 7 daily and 4 weekly copies, verified). `.dump` files have no verifier and so are never candidates. The pack has no roots; set them in `machine.toml` (inside the scan roots). Without `backup_roots` the rules yield no candidates and scan prints a warning saying so:

```toml
roots = ["<backup parent folder>"]
backup_roots = ["<backup parent folder>/backups"]
backup_exclude = ["<backup parent folder>/backups/do-not-touch"]
```

## Running the tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -t .
```

Works on Python 3.12 to 3.15 (`tests/` is a package). GitHub Actions runs this suite on every push to `main`, every pull request, and on demand (`.github/workflows/tests.yml`), so this is the one documented command.
