# sweepsmith

Policy-driven workspace scanner for developer machines running multiple coding agents.

It never deletes what you or your agents wrote. It identifies what a tool can rebuild, marks authored or uncertain items to keep, and reports everything in text or JSON before any action is ever taken.

## Design principles

- **Zero external dependencies**: built purely on the Python 3.11+ standard library.
- **Read-only by default**: `sweepsmith scan` inspects roots without modifying files, timestamps, or repositories.
- **Safety classes**:
  - `regenerable`: dependency folders, build outputs, and caches that tools can rebuild.
  - `authored`: logs, scratch folders, or user artifacts that are never deleted automatically.
  - `foreign`: items owned by another user, session, or unlabelled external source.
  - `unknown`: anything unclassified, treated safely as keep.
- **Unsure means keep**: if `lsof` or `du` fails or times out, affected paths become `keep (unsure: <reason>)`.
- **Protected paths**: dotfiles, credentials, `.git`, `.env*`, and system keychains are never candidates.

## Usage

```bash
PYTHONPATH=src python3 -m sweepsmith scan --root /path/to/workspace
PYTHONPATH=src python3 -m sweepsmith scan --root /path/to/workspace --json
PYTHONPATH=src python3 -m sweepsmith scan --root /path/to/workspace --jobs 3 --budget-seconds 900 --fail-on-partial
PYTHONPATH=src python3 -m sweepsmith scan --root /path/to/workspace --fail-over-gb 10

# Read-only dry-run plan of actionable candidates (no changes are made)
PYTHONPATH=src python3 -m sweepsmith plan --root /path/to/workspace
PYTHONPATH=src python3 -m sweepsmith plan --root /path/to/workspace --category caches --min-size-mb 100 --min-age-days 14
PYTHONPATH=src python3 -m sweepsmith plan --root /path/to/workspace --json

# Read-only review of untracked, non-ignored files in git repos (output stays local; filenames may be sensitive)
PYTHONPATH=src python3 -m sweepsmith review --root /path/to/workspace
PYTHONPATH=src python3 -m sweepsmith review --root /path/to/workspace --json
```

See [docs/REPORT.md](docs/REPORT.md) for the full JSON report schema.
