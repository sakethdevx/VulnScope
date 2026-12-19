"""Load pattern files. The library directory is empty until a human curates patterns."""

from __future__ import annotations

from pathlib import Path

from vulnscope.core.errors import ManifestError
from vulnscope.core.yamlio import load_yaml_file
from vulnscope.patterns.models import Pattern, pattern_problems

PATTERN_SUFFIX = ".pattern.yaml"


def load_pattern(path: Path) -> Pattern:
    try:
        pattern = Pattern.model_validate(load_yaml_file(path))
    except ManifestError:
        raise
    except Exception as exc:
        raise ManifestError(f"{path.name}: invalid pattern: {exc}") from exc
    if path.name != f"{pattern.id}{PATTERN_SUFFIX}":
        raise ManifestError(f"{path.name}: file name must be {pattern.id}{PATTERN_SUFFIX}")
    problems = pattern_problems(pattern)
    if problems:
        raise ManifestError(f"{path.name}: " + "; ".join(problems))
    return pattern


def load_patterns(directory: Path) -> list[Pattern]:
    if not directory.is_dir():
        return []
    return [load_pattern(p) for p in sorted(directory.glob(f"*{PATTERN_SUFFIX}"))]
