"""Foundation smoke tests: the package imports and every planned module exists.

These guard the module map documented in ARCHITECTURE.md. When a module is
added or renamed, update both the docs and this list.

The submission tripwire below is a *static* check. It is deliberately described
for what it is: it catches obvious ways of adding sending code to ``reporting``
(module names, network/email/subprocess imports, dynamic imports and ``eval``). It
does **not** prove that no code can send data, so code review still applies.
"""

import ast
import importlib
import pkgutil
from pathlib import Path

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

# Top-level modules that `reporting` must not import. Reports are drafted to local
# files; a human sends them. Extend this list rather than weakening it.
FORBIDDEN_IMPORT_ROOTS = {
    # standard library: networking, mail, shells, dynamic loading
    "socket",
    "ssl",
    "http",
    "urllib",
    "xmlrpc",
    "smtplib",
    "imaplib",
    "poplib",
    "ftplib",
    "telnetlib",
    "webbrowser",
    "subprocess",
    "importlib",
    # common third-party clients
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "websockets",
    "paramiko",
    "pycurl",
    "aiosmtplib",
    "boto3",
    "slack_sdk",
    "sendgrid",
}
FORBIDDEN_CALL_NAMES = {"__import__", "eval", "exec"}
FORBIDDEN_OS_ATTRS = {"system", "popen"}


def find_forbidden_constructs(source: str) -> list[str]:
    """Return a description of each forbidden construct found in ``source``."""
    problems: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            roots = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            roots = [(node.module or "").split(".")[0]] if node.level == 0 else []
        else:
            roots = []
        problems += [f"import of '{r}'" for r in roots if r in FORBIDDEN_IMPORT_ROOTS]
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALL_NAMES:
                problems.append(f"call to '{func.id}'")
            if (
                isinstance(func, ast.Attribute)
                and func.attr in FORBIDDEN_OS_ATTRS
                and isinstance(func.value, ast.Name)
                and func.value.id == "os"
            ):
                problems.append(f"call to 'os.{func.attr}'")
    return problems


def test_version_is_defined() -> None:
    assert vulnscope.__version__


@pytest.mark.parametrize("name", MODULES)
def test_module_is_importable_and_documented(name: str) -> None:
    module = importlib.import_module(f"vulnscope.{name}")
    assert module.__doc__ and module.__doc__.strip(), f"vulnscope.{name} needs a docstring"


def test_reporting_has_no_submission_named_modules() -> None:
    """Tripwire 1: no `reporting` module is named like a submit/send feature."""
    import vulnscope.reporting as reporting

    names = [m.name for m in pkgutil.walk_packages(reporting.__path__)]
    assert not any("submit" in n or "send" in n for n in names)


def test_reporting_has_no_forbidden_imports_or_dynamic_code() -> None:
    """Tripwire 2: no `reporting` file imports network/email/shell facilities or uses eval/exec.

    Static and best-effort (see module docstring). Currently the package contains only
    its docstring, so this protects *future* code.
    """
    import vulnscope.reporting as reporting

    offenders: dict[str, list[str]] = {}
    for root in reporting.__path__:
        for path in Path(root).rglob("*.py"):
            problems = find_forbidden_constructs(path.read_text(encoding="utf-8"))
            if problems:
                offenders[str(path)] = problems
    assert not offenders, f"forbidden constructs in reporting: {offenders}"


@pytest.mark.parametrize(
    "source",
    [
        "import requests",
        "import urllib.request",
        "from urllib.request import urlopen",
        "from http.client import HTTPSConnection",
        "import subprocess as sp",
        "import smtplib",
        "import importlib",
        "x = __import__('socket')",
        "eval('1')",
        "import os\nos.system('curl example.org')",
    ],
)
def test_tripwire_detects_forbidden_constructs(source: str) -> None:
    """The tripwire must actually fire, otherwise the checks above would pass vacuously."""
    assert find_forbidden_constructs(source)


@pytest.mark.parametrize(
    "source",
    [
        "import json\nfrom pathlib import Path\nPath('draft.md').write_text(json.dumps({}))",
        "from . import helper",
        "import os\nos.getcwd()",
    ],
)
def test_tripwire_allows_ordinary_code(source: str) -> None:
    assert find_forbidden_constructs(source) == []
