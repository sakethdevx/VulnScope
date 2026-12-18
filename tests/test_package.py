"""Foundation smoke tests: the package imports and every planned module exists.

These guard the module map documented in ARCHITECTURE.md. When a module is
added or renamed, update both the docs and this list.
"""

import importlib

import pytest

import vulnscope

MODULES = [
    "core",
    "intel",
    "corpus",
    "patterns",
    "discovery",
    "analysis",
    "findings",
    "evaluation",
    "reporting",
    "organisations",
    "storage",
    "api",
]


def test_version_is_defined() -> None:
    assert vulnscope.__version__


@pytest.mark.parametrize("name", MODULES)
def test_module_is_importable_and_documented(name: str) -> None:
    module = importlib.import_module(f"vulnscope.{name}")
    assert module.__doc__ and module.__doc__.strip(), f"vulnscope.{name} needs a docstring"


def test_reporting_has_no_submission_code() -> None:
    """Guardrail: reports are drafted, never submitted automatically."""
    import pkgutil

    import vulnscope.reporting as reporting

    names = [m.name for m in pkgutil.iter_modules(reporting.__path__)]
    assert not any("submit" in n or "send" in n for n in names)
