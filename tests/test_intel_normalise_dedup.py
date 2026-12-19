"""Advisory normalisers and de-duplication.

Fixtures are hand-written, minimal records in the *documented public formats* (OSV schema, GitHub
REST advisories, NVD API 2.0, MITRE CWE CSV). They are not captured responses and say nothing about
real vulnerabilities; the commit hashes and ids are fictional.
"""

from __future__ import annotations

import itertools
from datetime import UTC, datetime

import pytest

from vulnscope.intel.advisory import Advisory
from vulnscope.intel.dedup import canonical_id, deduplicate, merge
from vulnscope.intel.normalise import (
    NormaliseError,
    commit_from_url,
    normalise_cwe,
    normalise_ghsa,
    normalise_nvd,
    normalise_osv,
    parse_cwe_catalogue,
    parse_time,
)

SHA = "a" * 40
SHA2 = "b" * 40
REPO = "https://github.com/example/lib"


def osv_record(**kw) -> dict:
    base = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2030-0001"],
        "summary": "Path traversal in example-lib",
        "details": "Longer text.",
        "modified": "2030-02-01T00:00:00Z",
        "published": "2030-01-01T00:00:00Z",
        "database_specific": {"cwe_ids": ["CWE-22", "CWE-23"]},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
        "credits": [{"name": "someone", "type": "FINDER", "contact": ["https://example.org/p"]}],
        "references": [
            {"type": "FIX", "url": f"{REPO}/commit/{SHA}"},
            {"type": "WEB", "url": "https://example.org/advisory"},
        ],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "example-lib"},
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": REPO,
                        "events": [{"introduced": "0"}, {"fixed": SHA}],
                    },
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]},
                ],
            }
        ],
    }
    return {**base, **kw}


def test_osv_normalisation() -> None:
    adv = normalise_osv(osv_record())
    assert adv.id == "GHSA-aaaa-bbbb-cccc"
    assert adv.sources == ("osv",)
    assert adv.aliases == ("CVE-2030-0001",)
    assert adv.cwes == ("CWE-22", "CWE-23")
    assert adv.names == {"GHSA-aaaa-bbbb-cccc", "CVE-2030-0001"}
    assert adv.published == datetime(2030, 1, 1, tzinfo=UTC)
    assert [(a.ecosystem, a.package, a.range_type, a.fixed) for a in adv.affected] == [
        ("PyPI", "example-lib", "GIT", (SHA,)),
        ("PyPI", "example-lib", "ECOSYSTEM", ("1.2.3",)),
    ]
    # the same commit found through the GIT range and the FIX reference stays two origins
    assert {(f.commit, f.origin) for f in adv.fixes} == {(SHA, "osv:range"), (SHA, "osv:reference")}
    assert all(f.repo == REPO for f in adv.fixes)
    assert adv.severities[0].scheme == "CVSS_V3"
    assert [(c.name, c.role) for c in adv.credits] == [("someone", "FINDER")]
    assert "contact" not in adv.credits[0].model_dump()  # minimal personal data
    assert "https://example.org/advisory" in adv.references


def test_osv_requires_an_id_and_tolerates_odd_shapes() -> None:
    with pytest.raises(NormaliseError):
        normalise_osv({"summary": "no id"})
    with pytest.raises(NormaliseError):
        normalise_osv("not a dict")
    adv = normalise_osv({"id": "OSV-1", "aliases": "oops", "affected": [None, 3], "references": {}})
    assert adv.id == "OSV-1"
    assert adv.affected == ()
    assert adv.aliases == ()


def test_osv_ignores_non_commit_fix_values_in_git_ranges() -> None:
    record = osv_record(
        affected=[{"ranges": [{"type": "GIT", "repo": REPO, "events": [{"fixed": "v1.0"}]}]}],
        references=[],
    )
    assert normalise_osv(record).fixes == ()


def test_alias_equal_to_id_is_dropped() -> None:
    assert normalise_osv(osv_record(aliases=["GHSA-aaaa-bbbb-cccc", "CVE-2030-0001"])).aliases == (
        "CVE-2030-0001",
    )


@pytest.mark.parametrize("bad", ["yesterday", 5])
def test_bad_timestamps_are_reported(bad) -> None:
    with pytest.raises(NormaliseError):
        parse_time(bad)


def test_timestamps_without_zone_are_utc() -> None:
    assert parse_time("2030-01-01T00:00:00") == datetime(2030, 1, 1, tzinfo=UTC)
    assert parse_time(None) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("79", "CWE-79"), ("cwe-79", "CWE-79"), ("CWE-079", "CWE-79"), (79, "CWE-79"),
     ("NVD-CWE-Other", None), ("NVD-CWE-noinfo", None), ("", None), (None, None), ("CWE-", None)],
)  # fmt: skip
def test_cwe_normalisation(raw, expected) -> None:
    assert normalise_cwe(raw) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (f"{REPO}/commit/{SHA}", (REPO, SHA)),
        (f"{REPO}.git/commit/{SHA.upper()}", (REPO, SHA)),
        (f"https://gitlab.com/g/p/-/commit/{SHA}", ("https://gitlab.com/g/p", SHA)),
        (f"{REPO}/commit/{SHA}#diff", (REPO, SHA)),
        (f"{REPO}/pull/12", None),
        (f"{REPO}/commit/abc123", None),
        ("https://example.org/commit/" + SHA, None),
    ],
)
def test_commit_from_url(url, expected) -> None:
    assert commit_from_url(url) == expected


def ghsa_item(**kw) -> dict:
    base = {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "cve_id": "CVE-2030-0001",
        "summary": "Path traversal",
        "description": "Text.",
        "severity": "high",
        "identifiers": [
            {"type": "GHSA", "value": "GHSA-aaaa-bbbb-cccc"},
            {"type": "CVE", "value": "CVE-2030-0001"},
        ],
        "cwes": [{"cwe_id": "CWE-22", "name": "Path Traversal"}],
        "references": [f"{REPO}/commit/{SHA}", "https://example.org/x"],
        "vulnerabilities": [
            {
                "package": {"ecosystem": "pip", "name": "example-lib"},
                "vulnerable_version_range": "< 1.2.3",
                "first_patched_version": "1.2.3",
            }
        ],
        "cvss": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "score": 7.5},
        "credits": [{"user": {"login": "finder1"}, "type": "reporter"}],
        "published_at": "2030-01-01T00:00:00Z",
        "updated_at": "2030-02-01T00:00:00Z",
        "withdrawn_at": None,
    }
    return {**base, **kw}


def test_ghsa_normalisation() -> None:
    adv = normalise_ghsa(ghsa_item())
    assert adv.sources == ("ghsa",)
    assert adv.aliases == ("CVE-2030-0001",)
    assert adv.cwes == ("CWE-22",)
    assert adv.affected[0].fixed == ("1.2.3",)
    assert adv.affected[0].range_type == "< 1.2.3"
    assert adv.fixes[0].commit == SHA
    assert adv.severities[0].score == 7.5
    assert [(c.name, c.role) for c in adv.credits] == [("finder1", "reporter")]
    with pytest.raises(NormaliseError):
        normalise_ghsa({})


def test_ghsa_falls_back_to_the_severity_label() -> None:
    adv = normalise_ghsa(ghsa_item(cvss={}, severity="high"))
    assert [(s.scheme, s.value) for s in adv.severities] == [("label", "high")]


def nvd_item(**kw) -> dict:
    cve = {
        "id": "CVE-2030-0001",
        "published": "2030-01-02T00:00:00.000",
        "lastModified": "2030-02-02T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "es", "value": "texto"}, {"lang": "en", "value": "English text"}],
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-22"}, {"lang": "en", "value": "NVD-CWE-Other"}]}],
        "references": [
            {"url": f"{REPO}/commit/{SHA2}", "tags": ["Patch"]},
            {"url": "https://example.org/vendor", "tags": ["Vendor Advisory"]},
        ],
        "metrics": {"cvssMetricV31": [{"cvssData": {"vectorString": "CVSS:3.1/AV:N", "baseScore": 9.8}}]},
        **kw,
    }  # fmt: skip
    return {"cve": cve}


def test_nvd_normalisation() -> None:
    adv = normalise_nvd(nvd_item())
    assert adv.id == "CVE-2030-0001"
    assert adv.sources == ("nvd",)
    assert adv.summary == "English text"
    assert adv.cwes == ("CWE-22",)
    assert adv.fixes[0].commit == SHA2
    assert adv.severities[0].score == 9.8
    assert adv.withdrawn is None
    assert normalise_nvd(nvd_item(vulnStatus="Rejected")).withdrawn is not None
    assert normalise_nvd(nvd_item()["cve"]).id == "CVE-2030-0001"  # inner object accepted
    with pytest.raises(NormaliseError):
        normalise_nvd({"cve": {}})


def test_cwe_catalogue_parsing() -> None:
    text = 'CWE-ID,Name,Weakness Abstraction\n22,"Path Traversal",Base\n79,XSS,Base\n,blank,Base\nx,junk,Base\n'
    assert parse_cwe_catalogue(text) == {"CWE-22": "Path Traversal", "CWE-79": "XSS"}


# ------------------------------------------------------------------------------ dedup


def adv(source, ident, aliases=(), **kw) -> Advisory:
    return Advisory(id=ident, sources=(source,), aliases=tuple(aliases), **kw)


def test_canonical_id_preference() -> None:
    assert canonical_id(["OSV-5", "GHSA-x", "CVE-2030-1"]) == "CVE-2030-1"
    assert canonical_id(["OSV-5", "GHSA-x"]) == "GHSA-x"
    assert canonical_id(["PYSEC-9", "OSV-5"]) == "OSV-5"


def test_merge_unions_and_prefers_osv_text() -> None:
    a = normalise_osv(osv_record())
    g = normalise_ghsa(ghsa_item(summary="GHSA summary"))
    n = normalise_nvd(nvd_item())
    merged = merge([n, g, a])
    assert merged.id == "CVE-2030-0001"
    assert merged.aliases == ("GHSA-aaaa-bbbb-cccc",)
    assert merged.sources == ("osv", "ghsa", "nvd")
    assert merged.summary == "Path traversal in example-lib"  # OSV wins
    assert merged.cwes == ("CWE-22", "CWE-23")
    assert {f.commit for f in merged.fixes} == {SHA, SHA2}
    assert merged.published == datetime(2030, 1, 1, tzinfo=UTC)
    assert merged.modified == datetime(2030, 2, 2, tzinfo=UTC)


def test_merge_is_order_independent_and_idempotent() -> None:
    items = [normalise_osv(osv_record()), normalise_ghsa(ghsa_item()), normalise_nvd(nvd_item())]
    expected = merge(items)
    for order in itertools.permutations(items):
        assert merge(order) == expected
    assert merge([expected, expected]) == expected
    assert merge([expected, *items]) == expected


def test_newer_record_of_the_same_source_wins() -> None:
    old = adv("osv", "OSV-1", summary="old", modified=datetime(2030, 1, 1, tzinfo=UTC))
    new = adv("osv", "OSV-1", summary="new", modified=datetime(2030, 3, 1, tzinfo=UTC))
    assert merge([old, new]).summary == "new"
    assert merge([new, old]).summary == "new"


def test_deduplicate_groups_transitively() -> None:
    a = adv("osv", "GHSA-1", ["CVE-1"])
    b = adv("nvd", "CVE-1")
    c = adv("osv", "PYSEC-2", ["GHSA-1"])
    other = adv("osv", "GHSA-9")
    result = deduplicate([c, other, b, a])
    assert [r.id for r in result] == ["CVE-1", "GHSA-9"]
    assert result[0].aliases == ("GHSA-1", "PYSEC-2")


def test_merge_of_nothing_is_an_error() -> None:
    with pytest.raises(ValueError, match="nothing"):
        merge([])
