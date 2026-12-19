"""Target normalisation and strict YAML loading."""

import pytest

from vulnscope.core.errors import ManifestError, ScopeViolation
from vulnscope.core.targets import (
    HostEntry,
    normalise_path_prefix,
    normalise_repository,
    normalise_web_target,
    parse_host_entry,
    path_within,
)
from vulnscope.core.yamlio import load_yaml_text


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://github.com/o/r", "https://github.com/o/r"),
        ("HTTPS://GitHub.com/o/r.git", "https://github.com/o/r"),
        ("https://github.com./o/r/", "https://github.com/o/r"),
        ("https://github.com:443/o/r", "https://github.com/o/r"),
        ("https://git.example.org:8443/o//r", "https://git.example.org:8443/o/r"),
    ],
)
def test_repository_normalisation(raw: str, expected: str) -> None:
    assert normalise_repository(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "http://github.com/o/r",
        "git@github.com:o/r.git",
        "https://user:pw@github.com/o/r",
        "https://github.com/o/r?x=1",
        "https://github.com/o/../x",
        "https://github.com/",
        "https://github.com:99999/o/r",
        "https://exa mple.com/o/r",
        "ftp://github.com/o/r",
    ],
)
def test_repository_refusals(raw: str) -> None:
    with pytest.raises(ScopeViolation):
        normalise_repository(raw)


def test_repository_path_is_case_sensitive() -> None:
    assert normalise_repository("https://github.com/O/R") != normalise_repository(
        "https://github.com/o/r"
    )


def test_web_target_normalisation() -> None:
    t = normalise_web_target("HTTPS://Example.ORG.:443/a/./b/../c")
    assert (t.scheme, t.host, t.port, t.path) == ("https", "example.org", 443, "/a/c")
    assert normalise_web_target("http://example.org").path == "/"
    assert normalise_web_target("http://example.org/a/").path == "/a/"
    assert normalise_web_target("http://example.org/a/%2e%2e/b").path == "/b"


@pytest.mark.parametrize(
    "raw",
    [
        "ftp://example.org/",
        "https://u:p@example.org/",
        "https://example.org/..%2f..%2fetc",
        "https://example.org/%2e%2e/etc",
        "https://example.org/a/../../etc",
        "https://example.org/a\\b",
        "file:///etc/passwd",
        "https://",
        "https://exa mple.org/",
    ],
)
def test_web_target_refusals(raw: str) -> None:
    with pytest.raises(ScopeViolation):
        normalise_web_target(raw)


def test_host_entries() -> None:
    assert parse_host_entry("Example.org") == HostEntry("example.org")
    assert parse_host_entry("example.org:8443") == HostEntry("example.org", 8443)
    for bad in [
        "*.example.org",
        "https://example.org",
        "example.org/x",
        "a@b.org",
        "x:0",
        "x:y",
        "",
    ]:
        with pytest.raises(ManifestError):
            parse_host_entry(bad)


def test_host_entry_default_and_explicit_ports() -> None:
    plain = parse_host_entry("example.org")
    assert plain.matches("https", "example.org", 443)
    assert plain.matches("http", "example.org", 80)
    assert not plain.matches("https", "example.org", 8443)
    assert not plain.matches("https", "sub.example.org", 443)
    explicit = parse_host_entry("example.org:8443")
    assert explicit.matches("https", "example.org", 8443)
    assert not explicit.matches("https", "example.org", 443)


def test_path_prefixes() -> None:
    assert normalise_path_prefix("/api//v1/") == "/api/v1"
    assert normalise_path_prefix("/") == "/"
    for bad in ["api", "/a/../b", "/a\\b", "/%2e%2e/x"]:
        with pytest.raises(ManifestError):
            normalise_path_prefix(bad)
    assert path_within("/api/v1", "/api")
    assert path_within("/api", "/api")
    assert path_within("/api/", "/api")
    assert not path_within("/apiary", "/api")
    assert path_within("/anything", "/")


def test_yaml_booleans_are_strict() -> None:
    data = load_yaml_text("a: true\nb: false\nc: yes\nd: no\ne: on\nf: off\ng: y\nh: True\n")
    assert data["a"] is True
    assert data["b"] is False
    assert [data[k] for k in "cdefgh"] == ["yes", "no", "on", "off", "y", "True"]


def test_yaml_rejects_duplicate_keys_and_bad_syntax() -> None:
    with pytest.raises(ManifestError, match="duplicate key"):
        load_yaml_text("a: 1\na: 2\n")
    with pytest.raises(ManifestError, match="invalid YAML"):
        load_yaml_text("a: [1, 2\n")


def test_yaml_does_not_construct_python_objects() -> None:
    with pytest.raises(ManifestError):
        load_yaml_text("a: !!python/object/apply:os.system ['true']\n")
