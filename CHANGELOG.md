# Changelog

## Unreleased

## 0.2.0 - 2026-12-28

### Added

- Installable package with a `sweepsmith` console script, bundled rule packs in the wheel, GitHub Actions test and release workflows, and Trusted Publishing to PyPI.
- Optional `backup-retention` rule pack (`--rules backup-retention`) and a rule `keep` field: per source file keep the newest, daily and weekly copies, verify sqlite/gzip copies, report only. New machine settings `backup_roots` and `backup_exclude`.
- Optional `agent-factory` rule pack, selected with `--rules agent-factory` (test-framework temp folders, old agent run folders under `factory_artifact_roots`).
- `--rules` on `scan`, `plan` and `apply` accepts a bundled pack name or a file path; an invalid value exits with 2.
- `factory_artifact_roots` machine setting (no default) and a `roots_from` rule key.
- `--lsof-timeout` on `scan`, `plan` and `apply`, and the `lsof_timeout_seconds` machine setting (1 to 600 seconds, default 10). When `lsof` does not answer in time, the items are kept, their reason names the limit, and a warning says how to raise it.
- Hugging Face cache folders found anywhere under a scan root are reported, not only the standard hub folders.
- Folders that would be moved as a whole (authored folders and `temp_prefixes` folders) are looked through first. A repository inside with uncommitted, unpushed or unlanded work, a configured root, a protected or an excluded path, or anything newer than the rule's age keeps the folder.
- The same look also keeps a folder with a commit left only in the reflog, the repository of a removed submodule, files hidden with `--skip-worktree` or `--assume-unchanged`, a name that `lsof` writes differently, or a change made while the scan ran. A repository without a reflog stays too.
- `sweepsmith suggest`: a numbered list of at most ten lines (English or Turkish) of what could go, with the space it really frees apart from APFS clones and hard links, the last use, the effect and the risk. It reads the scan, places on a Mac the rules do not cover, JSON inventories of other tools and the preview list of Mole. New machine settings `never_suggest`, `suggest_handled`, `suggest_inventories`, `suggest_inventory_kinds`, `suggest_low_gain_gb`, `suggest_valid_days`, `suggest_language`, `mole_preview` and `trash_cmd`.
- `sweepsmith answer LIST --approve "1, 3" --decline "2"`: checks each approved path again and moves it with `trash_cmd`; a trial without `--yes`. An answer counts for one list only, and refused lines are not suggested again, also not one folder of a refused group.
- Refusals, `protected`, `never_suggest` and `exclude_file` hold (`protected` also in `scan` and `apply`) for a folder under every spelling a Mac accepts: any case, and both Unicode forms of letters such as ö and ş.
- `sweepsmith clones`: a read-only list of every clone, bare clone, linked checkout and loose folder with what exists only on this disk (commits, branches, tags, stashes, changed, new and ignored files), who uses it, and one suggestion: can go, push first, ask or keep. What the origin holds is asked of the origin itself; refusals given to `answer` hold here too.
- `suggest` leaves an app cache alone that holds `LocalHistory`, the saved states JetBrains editors keep there.
- `command_timeout_seconds` machine setting (1 to 600 seconds, default 10): the time limit of every command except `lsof`.

### Changed

- Docker images show their unique size, so layers shared by several images no longer count more than once; the reason names the shared part. When Docker does not give unique sizes, a warning says that shared layers may count twice.
- Ollama models show the size that removing the model would free. Blobs used by several models are one separate `//ollama/shared-blobs` item, so the total counts each blob once. When the model store cannot be read, the sizes come from `ollama list` and a warning says so.
- The text report shows symbolic links that point outside the scan roots as one line per root with their number. `--json` and `--ndjson` still list each link.
- Worktree folders whose `git worktree list` fails are measured instead of shown with size 0; a main repository (one with a `.git` folder) is not, because it can hold worktrees that are listed themselves. They stay `keep (unsure: ...)`.
- Saved scans, the free-space log and the alarm state are created readable by the owner only (new folders `0700`, files `0600`). Existing files get the same mode the next time they are written; a link in place of such a file is written through and its target keeps its mode.
- Require Python 3.12 or newer (`requires-python = ">=3.12"`); the test suite is documented and run for Python 3.12 to 3.15.
- A worktree directly inside a `factory_artifact_roots` folder gets one verdict, from the git provider; the run-artifact rule keeps it.
- When one `du` call for many folders reaches its time limit, the folders are measured one by one.
- Candidates are checked against a second process list at the end of the scan.
- Of Mole only `mo clean --dry-run` can be run, word for word; before, `mo --version` and more words after `clean --dry-run` passed.

### Fixed

- A process standing in a folder above no longer marks every run folder, worktree or project below it as used. Above a folder, only a process inside the same project counts.
- The scan no longer takes its own `du` and `git` commands for users of the scanned folders.
- The in-use check matches a folder that is named relative to a process's folder, quoted, with spaces or before a `;`, reached through a symbolic link, spelled in another case on macOS, or printed by `lsof` with `\xNN` escapes (no UTF-8 locale).
- Untracked files count even when the user's git settings hide them.
- README: `apply` never moves folders of class `authored`.

## 0.1.0 - 2026-11-22

First release.

### Added

- Read-only scanners for the filesystem, git repositories, Docker, local models and running processes, with text and JSON reports.
- Default rule pack covering dependency folders, build outputs and tool caches (pytest, mypy, ruff, Next.js, Turbo, Terraform, .NET bin/obj and more).
- Activity tiers (hot, warm, cool, cold) and a `git_ignored` proof so recently used repositories keep their build outputs.
- `plan` command that lists what could be reclaimed without touching anything.
- `review` command for read-only inspection of untracked files in repositories.
- `apply` command that moves candidates to a quarantine with a manifest and a lockfile, plus `restore` and a gated `purge` (off unless `purge_enabled` is set).
- `stop-process` command that stops an explicitly named PID only.
- `--exclude-file` and a `machine.toml` default exclude list, honoured by scan, apply and purge.
- Scan controls: `--jobs`, `--budget-seconds`, `--fail-on-partial` and `--fail-over-gb`, with per-provider timings in the report.
- Per-owner totals and a report-only totals line in scan reports.
- Machine config keys `warm_days`, `idle_days`, `review_skip` and `purge_enabled`.

### Changed

- Scan providers run concurrently, and the models, git and filesystem providers are faster.
- Explicit dot-folder roots are allowed while sensitive paths stay protected.
- The in-use check uses a fixed allowlist of read-only `ps`, `launchctl`, `lsof` and git commands.

### Fixed

- Malformed plists are skipped and a failing provider is recorded as a warning instead of aborting the scan.
- Excluded paths now match across case differences, `/private` aliases and symlinks.
- The git-ignore root is found above the scan roots.
- `generated_at` in plans is formatted as ISO 8601 UTC.
- Test suite no longer flakes under load, and the documented `discover` command works on Python 3.12 to 3.15.
