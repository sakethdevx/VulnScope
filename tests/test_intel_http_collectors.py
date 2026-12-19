"""Polite HTTP client and collectors, with a mock transport only: no test touches the network."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest

from test_intel_normalise_dedup import SHA, ghsa_item, nvd_item, osv_record
from vulnscope.core.errors import FetchError, HostNotAllowed
from vulnscope.intel import collectors
from vulnscope.intel.collectors import (
    CweCollector,
    GhsaCollector,
    NvdCollector,
    OsvCollector,
)
from vulnscope.intel.http import ALLOWED_HOSTS, USER_AGENT, PoliteClient


class Recorder:
    """A transport that records requests and replays queued responses."""

    def __init__(self, *responses: httpx.Response | Exception) -> None:
        self.queue = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        item = self.queue.pop(0) if len(self.queue) > 1 else self.queue[0]
        if isinstance(item, Exception):
            raise item
        return item


def client(*responses, **kw) -> tuple[PoliteClient, Recorder, list[float]]:
    recorder = Recorder(*responses)
    sleeps: list[float] = []
    now = {"t": 0.0}

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now["t"] += seconds

    c = PoliteClient(
        transport=httpx.MockTransport(recorder),
        sleep=sleep,
        monotonic=lambda: now["t"],
        wall_clock=lambda: 1_000_000.0 + now["t"],
        **kw,
    )
    return c, recorder, sleeps


def ok(body: object = b"{}", status: int = 200, headers: dict | None = None) -> httpx.Response:
    content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return httpx.Response(status, content=content, headers=headers or {})


# ------------------------------------------------------------------ allowlist


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "http://api.osv.dev/v1/vulns/X",  # not https
        "https://api.osv.dev.evil.com/",
        "https://evil.com/?u=api.osv.dev",
        "https://user:pw@api.osv.dev/",
        "ftp://api.osv.dev/",
        "https://app.example.org/login",
    ],
)
def test_hosts_outside_the_allowlist_are_refused_before_any_request(url: str) -> None:
    c, recorder, _ = client(ok())
    with pytest.raises(HostNotAllowed):
        c.get(url)
    with pytest.raises(HostNotAllowed):
        c.post_json(url, {})
    assert recorder.requests == []


def test_allowlist_is_exactly_the_documented_advisory_sources() -> None:
    assert {
        "api.osv.dev",
        "osv-vulnerabilities.storage.googleapis.com",
        "api.github.com",
        "services.nvd.nist.gov",
        "cwe.mitre.org",
    } == ALLOWED_HOSTS
    for name in ("OSV_API", "OSV_BULK", "GHSA_API", "NVD_API", "CWE_CSV"):
        host = getattr(collectors, name).split("/")[2]
        assert host in ALLOWED_HOSTS, name


def test_generic_user_agent_and_no_personal_details() -> None:
    c, recorder, _ = client(ok())
    c.get("https://api.osv.dev/v1/vulns/OSV-1")
    sent = recorder.requests[0].headers["user-agent"]
    assert sent == USER_AGENT
    assert "@" not in sent
    assert "saketh" not in sent.lower()


# ------------------------------------------------------------------ retries, redirects, pacing


def test_retries_5xx_with_exponential_backoff_then_succeeds() -> None:
    c, recorder, sleeps = client(
        ok(status=503), ok(status=502), ok({"fine": True}), backoff_seconds=1.0
    )
    response = c.get("https://api.github.com/advisories")
    assert response.status == 200
    assert len(recorder.requests) == 3
    assert [s for s in sleeps if s >= 1.0][:2] == [1.0, 2.0]


def test_retry_after_is_honoured_and_capped() -> None:
    c, _, sleeps = client(
        ok(status=429, headers={"retry-after": "7"}),
        ok(status=429, headers={"retry-after": "99999"}),
        ok(),
    )
    c.get("https://api.github.com/advisories")
    assert 7.0 in sleeps
    assert 120.0 in sleeps


def test_gives_up_after_max_retries() -> None:
    c, recorder, _ = client(ok(status=503), max_retries=2)
    with pytest.raises(FetchError, match="gave up after 3 attempts"):
        c.get("https://api.github.com/advisories")
    assert len(recorder.requests) == 3


def test_transport_errors_are_retried_and_reported_without_details() -> None:
    c, recorder, _ = client(httpx.ConnectError("secret-host-detail"), ok(), max_retries=1)
    assert c.get("https://api.osv.dev/v1/vulns/X").status == 200
    c2, _, _ = client(httpx.ConnectError("boom"), max_retries=1)
    with pytest.raises(FetchError) as caught:
        c2.get("https://api.osv.dev/v1/vulns/X")
    assert "boom" not in str(caught.value)
    assert len(recorder.requests) == 2


def test_client_errors_are_not_retried() -> None:
    c, recorder, _ = client(ok(status=404))
    with pytest.raises(FetchError, match="HTTP 404"):
        c.get("https://api.osv.dev/v1/vulns/MISSING")
    assert len(recorder.requests) == 1


def test_redirect_within_the_allowlist_is_followed_and_off_list_is_refused() -> None:
    c, recorder, _ = client(
        ok(status=302, headers={"location": "https://api.github.com/advisories?page=2"}), ok()
    )
    assert c.get("https://api.osv.dev/v1/vulns/X").status == 200
    assert str(recorder.requests[1].url) == "https://api.github.com/advisories?page=2"
    c, recorder, _ = client(ok(status=302, headers={"location": "https://evil.example/steal"}))
    with pytest.raises(HostNotAllowed):
        c.get("https://api.osv.dev/v1/vulns/X")
    assert len(recorder.requests) == 1  # the off-list hop was never requested
    c, _, _ = client(ok(status=302, headers={"location": "https://api.osv.dev/loop"}))
    with pytest.raises(FetchError, match="too many redirects"):
        c.get("https://api.osv.dev/loop")


def test_minimum_interval_per_host() -> None:
    c, _, sleeps = client(ok(), min_interval={"services.nvd.nist.gov": 6.0})
    c.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": "CVE-2030-0001"})
    c.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": "CVE-2030-0002"})
    assert sleeps == [6.0]


# ------------------------------------------------------------------ cache and secrets


def test_cache_serves_repeat_gets_until_the_ttl_expires(tmp_path: Path) -> None:
    c, recorder, sleeps = client(
        ok({"n": 1}), ok({"n": 2}), cache_dir=tmp_path, cache_ttl_seconds=100
    )
    url = "https://api.osv.dev/v1/vulns/X"
    first = c.get(url)
    second = c.get(url)
    assert (first.from_cache, second.from_cache) == (False, True)
    assert second.body == first.body
    assert len(recorder.requests) == 1
    sleeps.append(0)  # clock only advances through sleeps; advance it past the TTL
    c._monotonic = lambda: 0.0  # noqa: SLF001
    c._wall = lambda: 1_000_000.0 + 500  # noqa: SLF001
    assert c.get(url).from_cache is False
    assert len(recorder.requests) == 2


def test_damaged_cache_entries_are_just_misses(tmp_path: Path) -> None:
    c, recorder, _ = client(ok(), cache_dir=tmp_path)
    url = "https://api.osv.dev/v1/vulns/X"
    c.get(url)
    for f in tmp_path.iterdir():
        f.write_text("{not json")
    assert c.get(url).from_cache is False
    assert len(recorder.requests) == 2


def test_nvd_api_key_goes_only_to_nvd_and_never_into_the_cache(tmp_path: Path) -> None:
    c, recorder, _ = client(ok(), cache_dir=tmp_path, nvd_api_key="SECRET-KEY-123")
    c.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": "CVE-2030-0001"})
    c.get("https://api.osv.dev/v1/vulns/X")
    assert recorder.requests[0].headers["apikey"] == "SECRET-KEY-123"
    assert "apikey" not in recorder.requests[1].headers
    assert all("SECRET-KEY-123" not in f.read_text() for f in tmp_path.iterdir())


def test_post_json_is_not_cached() -> None:
    c, recorder, _ = client(ok())
    c.post_json("https://api.osv.dev/v1/query", {"package": {"name": "x"}})
    c.post_json("https://api.osv.dev/v1/query", {"package": {"name": "x"}})
    assert len(recorder.requests) == 2
    assert json.loads(recorder.requests[0].content) == {"package": {"name": "x"}}


# ------------------------------------------------------------------ collectors


def test_osv_fetch_and_id_validation() -> None:
    c, recorder, _ = client(ok(osv_record()))
    adv = OsvCollector(c).fetch("GHSA-aaaa-bbbb-cccc")
    assert adv.id == "GHSA-aaaa-bbbb-cccc"
    assert str(recorder.requests[0].url) == "https://api.osv.dev/v1/vulns/GHSA-aaaa-bbbb-cccc"
    for bad in ["../x", "a b", "", "x" * 80, "A/B"]:
        with pytest.raises(ValueError, match="plausible"):
            OsvCollector(c).fetch(bad)
    assert len(recorder.requests) == 1


def make_zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def test_osv_ecosystem_archive_skips_bad_members() -> None:
    archive = make_zip(
        {
            "a.json": json.dumps(osv_record(id="OSV-A", aliases=[])).encode(),
            "b.json": b"not json",
            "c.json": json.dumps({"summary": "no id"}).encode(),
            "readme.txt": b"ignored",
            "d.json": json.dumps(osv_record(id="OSV-D", aliases=[])).encode(),
        }
    )
    c, recorder, _ = client(ok(archive))
    result = list(OsvCollector(c).fetch_ecosystem("PyPI"))
    assert [a.id for a in result] == ["OSV-A", "OSV-D"]
    assert str(recorder.requests[0].url).endswith("/PyPI/all.zip")
    with pytest.raises(ValueError, match="plausible"):
        list(OsvCollector(c).fetch_ecosystem("../etc"))
    with pytest.raises(FetchError, match="not a valid zip"):
        list(OsvCollector.read_archive(b"garbage"))


def test_ghsa_pagination_follows_link_next_and_stops() -> None:
    page1 = ok([ghsa_item(ghsa_id="GHSA-1111-1111-1111", cve_id=None, identifiers=[])],
               headers={"link": '<https://api.github.com/advisories?after=abc>; rel="next"'})  # fmt: skip
    page2 = ok([ghsa_item(ghsa_id="GHSA-2222-2222-2222", cve_id=None, identifiers=[]), {"bad": 1}])
    c, recorder, _ = client(page1, page2)
    result = list(GhsaCollector(c).fetch_pages(ecosystem="pip", max_pages=5))
    assert [a.id for a in result] == ["GHSA-1111-1111-1111", "GHSA-2222-2222-2222"]
    assert "ecosystem=pip" in str(recorder.requests[0].url)
    assert str(recorder.requests[1].url) == "https://api.github.com/advisories?after=abc"
    c, recorder, _ = client(page1)
    assert len(list(GhsaCollector(c).fetch_pages(max_pages=1))) == 1  # max_pages caps the walk
    c, _, _ = client(ok({"not": "a list"}))
    with pytest.raises(FetchError):
        list(GhsaCollector(c).fetch_pages())


def test_nvd_fetch() -> None:
    c, recorder, _ = client(ok({"vulnerabilities": [nvd_item()]}), ok({"vulnerabilities": []}))
    assert NvdCollector(c).fetch("CVE-2030-0001").id == "CVE-2030-0001"
    assert "cveId=CVE-2030-0001" in str(recorder.requests[0].url)
    assert NvdCollector(c).fetch("CVE-2030-0002") is None
    with pytest.raises(ValueError, match="CVE"):
        NvdCollector(c).fetch("CVE-1")


def test_cwe_catalogue_fetch() -> None:
    archive = make_zip({"cwec.csv": b"CWE-ID,Name\n22,Path Traversal\n"})
    c, _, _ = client(ok(archive))
    assert CweCollector(c).fetch() == {"CWE-22": "Path Traversal"}
    c, _, _ = client(ok(b"junk"))
    with pytest.raises(FetchError):
        CweCollector(c).fetch()


def test_bad_json_is_a_fetch_error() -> None:
    c, _, _ = client(ok(b"<html>not json</html>"))
    with pytest.raises(FetchError, match="not valid JSON"):
        OsvCollector(c).fetch("OSV-1")


def test_fix_commit_is_reachable_from_a_fetched_advisory() -> None:
    c, _, _ = client(ok(osv_record()))
    assert SHA in {f.commit for f in OsvCollector(c).fetch("GHSA-aaaa-bbbb-cccc").fixes}
