"""Guard-checked, audited analyser execution."""

from __future__ import annotations

import shutil
import subprocess  # noqa: S404 - fixed analyser binaries, list args, no shell
from collections.abc import Callable, Sequence
from pathlib import Path

from vulnscope.analysis.adapters import ANALYSERS, Analyser, ParseError
from vulnscope.analysis.model import AnalysisResult
from vulnscope.core.errors import FetchError
from vulnscope.core.guard import Action, ActionKind, ScopeGuard, Target

#: ``(argv, cwd) -> (exit_code, stdout)``. Injectable so tests never run a real tool.
Exec = Callable[[Sequence[str], Path | None], tuple[int, str]]
TIMEOUT_SECONDS = 1800


def run_subprocess(argv: Sequence[str], cwd: Path | None = None) -> tuple[int, str]:
    binary = shutil.which(argv[0])
    if binary is None:
        raise FetchError(f"{argv[0]} is not installed (see the analysis package docstring)")
    try:
        done = subprocess.run(  # noqa: S603 - resolved binary, list args, no shell
            [binary, *argv[1:]], cwd=cwd, capture_output=True, text=True, check=False,
            timeout=TIMEOUT_SECONDS,
        )  # fmt: skip
    except subprocess.TimeoutExpired as exc:
        raise FetchError(f"{argv[0]} timed out") from exc
    return done.returncode, done.stdout


class AnalysisRunner:
    """The guard is a required argument: an analyser cannot be run without one."""

    def __init__(self, guard: ScopeGuard, *, execute: Exec = run_subprocess) -> None:
        self._guard = guard
        self._exec = execute

    def run(
        self, tool: str, repository: str, directory: Path, *, ruleset: str | None = None
    ) -> AnalysisResult:
        analyser: Analyser = ANALYSERS[tool]
        self._guard.require(Target(repository=repository), Action(ActionKind.ANALYSE, tool))
        if not directory.is_dir():
            raise FetchError(f"{directory} is not a directory")
        argv = analyser.build(directory, ruleset)
        code, out = self._exec(argv, None)
        if code not in analyser.ok_exit_codes:
            raise FetchError(f"{tool} exited with {code}")
        try:
            findings, problems = analyser.parse(out)
        except ParseError as exc:
            raise FetchError(f"{tool}: {exc}") from exc
        version = self._version(analyser)
        return AnalysisResult(tool, version, tuple(findings), tuple(problems))

    def _version(self, analyser: Analyser) -> str:
        try:
            code, out = self._exec([analyser.name, *analyser.version_args], None)
        except FetchError:
            return "unknown"
        return out.strip().splitlines()[0] if code == 0 and out.strip() else "unknown"
