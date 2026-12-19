"""Dev/test split assignment by *repository*, and leakage checks.

The split is a pure function of the normalised repository URL and a fixed salt, so it is
deterministic, needs no stored state, and cannot put one repository on both sides. The sealed
``test`` split is used only for reported evaluations; nothing here reads it for iteration.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from vulnscope.core.targets import normalise_repository
from vulnscope.corpus.pair import CorpusPair

DEFAULT_SALT = "vulnscope-corpus-v1"
DEFAULT_TEST_FRACTION_PERCENT = 30


def assign_split(
    repository: str,
    *,
    test_percent: int = DEFAULT_TEST_FRACTION_PERCENT,
    salt: str = DEFAULT_SALT,
) -> str:
    """``"dev"`` or ``"test"`` for ``repository``; every pair from one repository agrees."""
    if not 0 <= test_percent <= 100:
        raise ValueError("test_percent must be between 0 and 100")
    key = f"{salt}|{normalise_repository(repository)}".encode()
    bucket = int.from_bytes(hashlib.sha256(key).digest()[:8], "big") % 100
    return "test" if bucket < test_percent else "dev"


def leakage_problems(pairs: Iterable[CorpusPair]) -> list[str]:
    """Repositories or advisories that appear in both splits, and fixes duplicated across pairs."""
    items = list(pairs)
    out: list[str] = []
    by_repo: dict[str, set[str]] = {}
    by_advisory: dict[str, set[str]] = {}
    fixes: dict[tuple[str, str], list[str]] = {}
    for p in items:
        repo = normalise_repository(p.repository)
        by_repo.setdefault(repo, set()).add(p.split)
        by_advisory.setdefault(p.advisory_id, set()).add(p.split)
        fixes.setdefault((repo, p.fixed_commit), []).append(p.id)
    out += [f"repository {r} is in both splits" for r, s in sorted(by_repo.items()) if len(s) > 1]
    out += [f"advisory {a} is in both splits" for a, s in sorted(by_advisory.items()) if len(s) > 1]
    out += [f"fix commit shared by pairs {ids}" for ids in fixes.values() if len(ids) > 1]
    return out


def wrong_splits(pairs: Iterable[CorpusPair], **kw: object) -> list[str]:
    """Pairs whose stored split disagrees with the deterministic assignment."""
    return [
        f"pair {p.id}: split is {p.split} but repository assigns {expected}"
        for p in pairs
        if (expected := assign_split(p.repository, **kw)) != p.split  # type: ignore[arg-type]
    ]
