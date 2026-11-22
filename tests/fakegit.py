"""Fake local git repository and bare origin builders for tests."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

DEFAULT_GITIGNORE = "node_modules/\n.venv/\nvenv/\n__pycache__/\ntarget/\nbuild/\ndist/\n.gradle/\n.next/\n.cache/\n.pytest_cache/\nDerivedData/\n.env*\ndata/\n"


def _hermetic_git_env(home: Path, base_env: Mapping[str, str]) -> dict[str, str]:
    env = dict(base_env)
    env["HOME"] = str(home)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_AUTHOR_NAME"] = "Test Bot"
    env["GIT_AUTHOR_EMAIL"] = "bot@example.invalid"
    env["GIT_COMMITTER_NAME"] = "Test Bot"
    env["GIT_COMMITTER_EMAIL"] = "bot@example.invalid"
    return env


def _run_git(
    args: tuple[str, ...],
    *,
    cwd: Path | None,
    env: Mapping[str, str],
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    argv = ["git"]
    if cwd is not None:
        argv.extend(["-C", str(cwd)])
    argv.extend(args)
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=dict(env),
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"git command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc


@dataclass
class FakeRepo:
    """Hermetic fake git repository backed by a local bare origin."""

    origin: Path
    repo: Path
    home: Path
    env: dict[str, str]

    def git(
        self,
        *args: str,
        cwd: Path | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        target = self.repo if cwd is None else cwd
        return _run_git(args, cwd=target, env=self.env, check=check)

    def commit_file(
        self,
        rel_path: str,
        content: str = "data\n",
        *,
        message: str = "update",
        cwd: Path | None = None,
        commit_ts: float | None = None,
    ) -> str:
        target_root = self.repo if cwd is None else cwd
        file_path = target_root / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        commit_env = dict(self.env)
        if commit_ts is not None:
            ts_str = f"@{int(commit_ts)} +0000"
            commit_env["GIT_AUTHOR_DATE"] = ts_str
            commit_env["GIT_COMMITTER_DATE"] = ts_str
        _run_git(("add", rel_path), cwd=target_root, env=commit_env)
        _run_git(("commit", "-m", message), cwd=target_root, env=commit_env)
        return self.git("rev-parse", "HEAD", cwd=target_root).stdout.strip()

    def push(
        self,
        branch: str = "main",
        *,
        cwd: Path | None = None,
        set_upstream: bool = True,
    ) -> None:
        target_root = self.repo if cwd is None else cwd
        if set_upstream:
            self.git("push", "-u", "origin", branch, cwd=target_root)
        else:
            self.git("push", "origin", branch, cwd=target_root)

    def create_branch(self, branch: str, start_point: str = "main") -> None:
        self.git("branch", branch, start_point)

    def add_worktree(
        self,
        wt_path: Path,
        *,
        branch: str | None = None,
        new_branch: str | None = None,
        start_point: str = "origin/main",
        detach: bool = False,
    ) -> Path:
        wt_path.parent.mkdir(parents=True, exist_ok=True)
        if detach:
            self.git("worktree", "add", "--detach", str(wt_path), start_point)
        elif new_branch is not None:
            self.git("worktree", "add", "-b", new_branch, str(wt_path), start_point)
        elif branch is not None:
            self.git("worktree", "add", str(wt_path), branch)
        else:
            raise ValueError("specify branch, new_branch, or detach=True")
        return wt_path

    def merge_into_main_and_push(self, branch: str) -> str:
        current = self.git("symbolic-ref", "--short", "HEAD").stdout.strip()
        if current != "main":
            self.git("checkout", "main")
        self.git("merge", "--no-ff", "-m", f"Merge {branch}", branch)
        self.git("push", "origin", "main")
        return self.git("rev-parse", "HEAD").stdout.strip()

    def lock_worktree(self, wt_path: Path, reason: str = "") -> None:
        if reason:
            self.git("worktree", "lock", "--reason", reason, str(wt_path))
        else:
            self.git("worktree", "lock", str(wt_path))

    def add_prunable_entry(self, name: str, missing_target: Path) -> None:
        entry_dir = self.repo / ".git" / "worktrees" / name
        entry_dir.mkdir(parents=True, exist_ok=True)
        (entry_dir / "gitdir").write_text(f"{missing_target / '.git'}\n", encoding="utf-8")
        head_sha = self.git("rev-parse", "HEAD").stdout.strip()
        (entry_dir / "HEAD").write_text(f"{head_sha}\n", encoding="utf-8")
        (entry_dir / "commondir").write_text("../..\n", encoding="utf-8")

    def break_remote_url(self, bad_url: str = "/nonexistent-origin-repo.git") -> None:
        self.git("remote", "set-url", "origin", bad_url)

    def set_age_hours(self, target: Path, hours: float, *, now: float) -> None:
        ts = now - (hours * 3600.0)
        if target.is_symlink() or not target.is_dir():
            os.utime(target, (ts, ts), follow_symlinks=False)
            return
        dirs: list[Path] = [target]
        files: list[Path] = []
        stack = [target]
        while stack:
            current = stack.pop()
            with os.scandir(current) as it:
                for entry in it:
                    p = Path(entry.path)
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        files.append(p)
                    else:
                        dirs.append(p)
                        stack.append(p)
        for f in files:
            os.utime(f, (ts, ts), follow_symlinks=False)
        for d in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
            os.utime(d, (ts, ts), follow_symlinks=False)


def create_fake_repo(
    base_dir: Path,
    name: str = "sample-repo",
    *,
    home: Path,
    base_env: Mapping[str, str],
    repo_parent: Path | None = None,
    set_remote_head: bool = True,
    gitignore: str = DEFAULT_GITIGNORE,
) -> FakeRepo:
    """Create a hermetic git repo with a local bare origin remote."""
    env = _hermetic_git_env(home, base_env)
    origin = base_dir / "_remotes" / f"{name}.git"
    repo_root = repo_parent if repo_parent is not None else (base_dir / "roots")
    repo = repo_root / name
    origin.parent.mkdir(parents=True, exist_ok=True)
    repo.parent.mkdir(parents=True, exist_ok=True)

    _run_git(("init", "--bare", "-b", "main", str(origin)), cwd=None, env=env)
    _run_git(("init", "-b", "main", str(repo)), cwd=None, env=env)

    fake = FakeRepo(origin=origin, repo=repo, home=home, env=env)
    fake.git("config", "user.name", "Test Bot")
    fake.git("config", "user.email", "bot@example.invalid")
    fake.git("config", "commit.gpgsign", "false")
    fake.git("remote", "add", "origin", str(origin))

    (repo / "README.md").write_text(f"# {name}\n", encoding="utf-8")
    (repo / ".gitignore").write_text(gitignore, encoding="utf-8")
    fake.git("add", "README.md", ".gitignore")
    fake.git("commit", "-m", "initial commit")
    fake.push("main", set_upstream=True)
    if set_remote_head:
        fake.git("remote", "set-head", "origin", "-a")
    return fake


__all__ = ["DEFAULT_GITIGNORE", "FakeRepo", "create_fake_repo"]
