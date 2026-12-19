"""Guarded clone and parent-vs-fix diff extraction.

* Cloning needs a ScopeGuard ``allow`` for the repository (a human-written manifest with basis
  ``public-open-source`` or stronger). No manifest, no clone: ``ScopeViolation``.
* Untrusted code is data. Clones use ``--no-checkout`` (no working tree, no hooks, no scripts run),
  no submodules, only the ``https`` protocol, and never prompt for credentials. Nothing from a
  clone is built or executed; diffs are read as text.
* ``git`` is run without a shell, by absolute path, with a minimal environment. The runner is
  injectable so tests can prove what would be executed.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # noqa: S404 - git only, no shell, arguments are lists
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from unidiff import PatchSet

from vulnscope.core.errors import FetchError, ScopeViolation
from vulnscope.core.guard import Action, ActionKind, ScopeGuard, Target
from vulnscope.core.targets import normalise_repository

Runner = Callable[[Sequence[str], Path | None], str]
_SHA = re.compile(r"^[0-9a-f]{40}$")
GIT_TIMEOUT_SECONDS = 600

DEPENDENCY_FILES = frozenset(
    {
        "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt",
        "poetry.lock", "pyproject.toml", "pipfile", "pipfile.lock", "go.mod", "go.sum",
        "cargo.toml",
        "cargo.lock", "gemfile", "gemfile.lock", "pom.xml", "build.gradle", "composer.json",
        "composer.lock", "uv.lock",
    }
)  # fmt: skip


def _git_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/nonexistent"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "https",
        "LC_ALL": "C",
    }


def run_git(args: Sequence[str], cwd: Path | None = None) -> str:
    """Run ``git`` (no shell); return stdout. Failures become ``FetchError`` without env dumps."""
    git = shutil.which("git")
    if git is None:
        raise FetchError("git is not installed")
    safe = ["-c", "core.hooksPath=/dev/null", "-c", "protocol.version=2"]
    try:
        done = subprocess.run(  # noqa: S603 - fixed binary, list args, no shell
            [git, *safe, *args],
            cwd=cwd, env=_git_env(), capture_output=True, text=True, check=False,
            timeout=GIT_TIMEOUT_SECONDS,
        )  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise FetchError(f"git {args[0]} timed out") from exc
    if done.returncode != 0:
        raise FetchError(f"git {args[0]} failed: {done.stderr.strip()[:300]}")
    return done.stdout


def workspace_path(workspace: Path, repository: str) -> Path:
    """Where a repository's clone lives: ``<workspace>/<host>__<owner>__<name>``."""
    parts = normalise_repository(repository).removeprefix("https://")
    slug = re.sub(r"[^a-z0-9._-]+", "__", parts.lower())
    dest = (workspace / slug).resolve()
    if workspace.resolve() not in dest.parents:
        raise ScopeViolation("clone destination escapes the workspace")
    return dest


def clone_repository(
    repository: str, workspace: Path, guard: ScopeGuard, *, run: Runner = run_git
) -> Path:
    """Partial, no-checkout clone of an **authorised** repository into ``workspace``."""
    guard.require(Target(repository=repository), Action(ActionKind.CLONE))
    dest = workspace_path(workspace, repository)
    if dest.exists():
        return dest
    workspace.mkdir(parents=True, exist_ok=True)
    run(
        [
            "clone", "--no-checkout", "--filter=blob:none", "--no-recurse-submodules",
            "--", normalise_repository(repository), str(dest),
        ],
        None,
    )  # fmt: skip
    return dest


@dataclass(frozen=True)
class FileChange:
    path: str
    added: int
    removed: int
    is_rename: bool
    hunks: tuple[tuple[int, int], ...]  # (start line in the pre-fix file, length)


@dataclass(frozen=True)
class DiffSummary:
    parent_commit: str
    fixed_commit: str
    files: tuple[FileChange, ...]

    @property
    def total_changed(self) -> int:
        return sum(f.added + f.removed for f in self.files)


def extract_diff(repo: Path, fixed_commit: str, *, run: Runner = run_git) -> DiffSummary:
    """Diff of ``fixed_commit`` against its single parent. Merge commits are refused."""
    if not _SHA.match(fixed_commit):
        raise ValueError("fixed_commit must be a full lowercase 40-hex SHA")
    parents = run(["rev-list", "--parents", "-n", "1", fixed_commit], repo).split()
    if not parents or parents[0] != fixed_commit:
        raise FetchError("commit not found")
    if len(parents) != 2:
        raise FetchError("fix commit is a merge or a root commit: not a focused single-parent fix")
    parent = parents[1]
    text = run(
        ["diff", "--no-color", "--no-ext-diff", "--no-textconv", "-U3", parent, fixed_commit], repo
    )
    files = []
    for patched in PatchSet(text):
        files.append(
            FileChange(
                path=patched.path,
                added=patched.added,
                removed=patched.removed,
                is_rename=patched.is_rename,
                hunks=tuple((h.source_start, h.source_length) for h in patched),
            )
        )
    return DiffSummary(parent, fixed_commit, tuple(files))


def focus_problems(
    summary: DiffSummary, *, max_files: int = 8, max_changed_lines: int = 400
) -> list[str]:
    """Heuristic reasons a fix may not be a focused single-concern change. A curator decides."""
    out: list[str] = []
    if not summary.files:
        return ["the commit changes no files"]
    if len(summary.files) > max_files:
        out.append(f"touches {len(summary.files)} files (limit {max_files})")
    if summary.total_changed > max_changed_lines:
        out.append(f"changes {summary.total_changed} lines (limit {max_changed_lines})")
    names = [PurePosixPath(f.path).name.lower() for f in summary.files]
    if all(n in DEPENDENCY_FILES or n.startswith("requirements") for n in names):
        out.append("only dependency or lock files changed (a dependency bump)")
    if all(f.is_rename for f in summary.files):
        out.append("only renames")
    if all(_is_test_or_doc(f.path) for f in summary.files):
        out.append("only tests or documentation changed")
    return out


def _is_test_or_doc(path: str) -> bool:
    p = PurePosixPath(path.lower())
    parts = set(p.parts)
    return bool(
        parts & {"test", "tests", "docs", "doc", "__tests__", "spec"}
        or p.name.startswith("test_")
        or p.suffix in {".md", ".rst", ".txt"}
    )
