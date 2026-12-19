"""Scope manifest validation and loading."""

import copy
from pathlib import Path

import pytest

from vulnscope.core.errors import ManifestError
from vulnscope.core.manifest import load_manifest, load_manifests, parse_manifest
from vulnscope.core.yamlio import load_yaml_file

ROOT = Path(__file__).resolve().parents[1]

WHITEBOX = {
    "target": {"id": "lib-a", "mode": "whitebox", "description": "A library"},
    "authorisation": {
        "basis": "public-open-source",
        "evidence_url": "https://example.org/SECURITY.md",
        "granted_by": "maintainers",
        "recorded_on": __import__("datetime").date(2026, 12, 1),
        "expires_on": __import__("datetime").date(2027, 3, 1),
    },
    "scope": {"repositories": ["https://github.com/example/lib-a"]},
    "limits": {"max_requests_per_second": 0, "active_testing_allowed": False},
    "reporting": {"contact": "security@example.org", "disclosure_policy_url": "https://e.org/p"},
}


def whitebox(**changes: object) -> dict:
    data = copy.deepcopy(WHITEBOX)
    for dotted, value in changes.items():
        section, _, key = dotted.partition("__")
        if key:
            data[section][key] = value
        else:
            data[section] = value
    return data


def blackbox(**changes: object) -> dict:
    data = whitebox(
        target__mode="blackbox",
        authorisation__basis="bug-bounty-program",
        authorisation__organisation_id="example-org",
        authorisation__policy_verified_on=__import__("datetime").date(2026, 12, 1),
        scope={"hosts": ["app.example.org"]},
        limits={"max_requests_per_second": 2, "active_testing_allowed": False},
    )
    for dotted, value in changes.items():
        section, _, key = dotted.partition("__")
        if key:
            data[section][key] = value
        else:
            data[section] = value
    return data


def test_valid_whitebox_and_blackbox_parse() -> None:
    assert parse_manifest(whitebox()).target.id == "lib-a"
    assert parse_manifest(blackbox()).target.mode.value == "blackbox"


def test_committed_example_manifest_is_valid() -> None:
    manifest = load_manifest(ROOT / "scopes" / "example.scope.yaml")
    assert manifest.target.mode.value == "whitebox"
    assert manifest.limits.active_testing_allowed is False


@pytest.mark.parametrize(
    ("data", "fragment"),
    [
        (whitebox(authorisation__expires_on=__import__("datetime").date(2026, 12, 1)), "after"),
        (whitebox(scope={"repositories": []}), "repositories"),
        (whitebox(scope={"repositories": ["https://github.com/a/b"], "hosts": ["x.org"]}), "hosts"),
        (whitebox(scope={"repositories": ["http://github.com/a/b"]}), "https"),
        (
            whitebox(limits={"max_requests_per_second": 1, "active_testing_allowed": False}),
            "network",
        ),
        (whitebox(limits={"max_requests_per_second": 0, "active_testing_allowed": True}), "active"),
        (whitebox(authorisation__basis="bug-bounty-program"), "organisation_id"),
        (whitebox(authorisation__basis="made-up"), "basis"),
        (whitebox(target__id="Bad Id"), "id"),
        (whitebox(target__mode="grey"), "mode"),
        (blackbox(authorisation__basis="public-open-source"), "public-open-source"),
        (blackbox(scope={"hosts": []}), "hosts"),
        (blackbox(scope={"hosts": ["*.example.org"]}), "host"),
        (blackbox(scope={"hosts": ["a.org"], "repositories": ["https://github.com/a/b"]}), "repos"),
        (blackbox(scope={"hosts": ["a.org"], "paths_allowed": ["relative"]}), "start with"),
        (
            blackbox(limits={"max_requests_per_second": -1, "active_testing_allowed": False}),
            "greater",
        ),
        (blackbox(limits={"max_requests_per_second": 1, "active_testing_allowed": "yes"}), "bool"),
    ],
)
def test_invalid_manifests_are_rejected(data: dict, fragment: str) -> None:
    with pytest.raises(ManifestError, match=fragment):
        parse_manifest(data)


def test_unknown_keys_and_wrong_shapes_are_rejected() -> None:
    data = whitebox()
    data["extra"] = 1
    with pytest.raises(ManifestError):
        parse_manifest(data)
    with pytest.raises(ManifestError):
        parse_manifest(["not", "a", "mapping"])
    missing = whitebox()
    del missing["limits"]
    with pytest.raises(ManifestError, match="limits"):
        parse_manifest(missing)


def test_yes_is_not_a_boolean_in_a_manifest_file(tmp_path: Path) -> None:
    text = (ROOT / "scopes" / "example.scope.yaml").read_text(encoding="utf-8")
    bad = tmp_path / "bad.scope.yaml"
    bad.write_text(text.replace("active_testing_allowed: false", "active_testing_allowed: no"))
    with pytest.raises(ManifestError, match="bad.scope.yaml"):
        load_manifest(bad)


def test_forbidden_actions_always_include_the_baseline() -> None:
    manifest = parse_manifest(whitebox(scope={"repositories": ["https://github.com/a/b"]}))
    assert {"denial-of-service", "social-engineering", "data-exfiltration"} <= manifest.forbidden


def test_manifest_is_immutable() -> None:
    manifest = parse_manifest(whitebox())
    with pytest.raises(ValueError, match="frozen"):
        manifest.target = None  # type: ignore[misc]


def test_directory_loading_skips_example_and_missing_directory(tmp_path: Path) -> None:
    assert load_manifests(tmp_path / "nope") == []
    example = (ROOT / "scopes" / "example.scope.yaml").read_text(encoding="utf-8")
    (tmp_path / "example.scope.yaml").write_text(example)
    assert load_manifests(tmp_path) == []  # the example never authorises anything
    (tmp_path / "real.scope.yaml").write_text(
        example.replace("example-open-source-lib", "real-one")
    )
    assert [m.target.id for m in load_manifests(tmp_path)] == ["real-one"]
    (tmp_path / "dup.scope.yaml").write_text(example.replace("example-open-source-lib", "real-one"))
    with pytest.raises(ManifestError, match="duplicate target ids"):
        load_manifests(tmp_path)


def test_example_file_parses_as_plain_yaml() -> None:
    assert isinstance(load_yaml_file(ROOT / "scopes" / "example.scope.yaml"), dict)
