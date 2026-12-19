"""Import-direction test (ADR 0001): fails the build when a module imports against the layering.

Rules: a module may import only from rows below it; modules in one row never import each other;
``storage`` may import ``core``; ``core`` imports no other VulnScope module. One extra rule stricter
than the row table: only ``reporting`` and ``api`` may import ``organisations`` at all, so that a
recognition score has no import path into discovery, analysis, findings or the guard.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import vulnscope

ROWS = [
    {"storage", "core"},
    {"intel", "organisations"},
    {"corpus"},
    {"patterns"},
    {"discovery", "analysis"},
    {"findings"},
    {"reporting", "evaluation"},
    {"api"},
]
RANK = {name: i for i, row in enumerate(ROWS) for name in row}
MAY_IMPORT_ORGANISATIONS = {"organisations", "reporting", "api"}
SRC = Path(vulnscope.__file__).parent


def imported_modules(source: str, package: str) -> set[str]:
    """Top-level VulnScope modules imported by ``source`` (absolute and relative imports)."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:  # relative: resolve against the file's own package
                base = ["vulnscope", package][: 2 - (node.level - 1)] if node.level <= 2 else []
                names = [".".join([*base, node.module or ""]).strip(".")]
                if node.level == 1 and not node.module:
                    names = [f"vulnscope.{package}"]
            else:
                names = [node.module or ""]
                if node.module == "vulnscope":
                    names = [f"vulnscope.{a.name}" for a in node.names]
        else:
            continue
        for name in names:
            parts = name.split(".")
            if parts[0] == "vulnscope" and len(parts) > 1:
                found.add(parts[1])
    return found


def violations(package: str, imported: set[str]) -> list[str]:
    problems = []
    for other in sorted(imported - {package}):
        if other not in RANK:
            continue
        if package == "core":
            problems.append(f"core must not import {other}")
        elif package == "storage" and other == "core":
            continue
        elif RANK[other] >= RANK[package]:
            problems.append(f"{package} must not import {other} (same or higher layer)")
        if other == "organisations" and package not in MAY_IMPORT_ORGANISATIONS:
            problems.append(f"{package} must not import organisations")
    return problems


def test_every_module_is_in_a_layer() -> None:
    on_disk = {p.name for p in SRC.iterdir() if p.is_dir() and (p / "__init__.py").exists()}
    assert on_disk == set(RANK)


def test_no_import_goes_against_the_layering() -> None:
    problems: dict[str, list[str]] = {}
    for package in RANK:
        for path in (SRC / package).rglob("*.py"):
            found = violations(package, imported_modules(path.read_text(encoding="utf-8"), package))
            if found:
                problems[str(path.relative_to(SRC))] = found
    assert not problems, problems


@pytest.mark.parametrize(
    ("package", "source", "expected"),
    [
        ("core", "from vulnscope.organisations import x", True),
        ("core", "import vulnscope.storage", True),
        ("discovery", "from vulnscope.organisations.scoring import score", True),
        ("discovery", "import vulnscope.organisations", True),
        ("analysis", "from vulnscope.discovery import y", True),  # same row
        ("patterns", "from vulnscope.findings import z", True),  # higher row
        ("organisations", "from vulnscope.intel import w", True),  # same row
        ("findings", "from vulnscope import organisations", True),
        ("storage", "from vulnscope.core.errors import E", False),
        ("reporting", "from vulnscope.organisations import O", False),
        ("discovery", "from vulnscope.core.guard import ScopeGuard", False),
        ("discovery", "import json", False),
    ],
)
def test_detector_catches_violations(package: str, source: str, expected: bool) -> None:
    """Positive and negative controls, so the check above cannot pass vacuously."""
    assert bool(violations(package, imported_modules(source, package))) is expected
