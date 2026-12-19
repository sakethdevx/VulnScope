"""Collectors: fetch from a public advisory source and normalise. They never scan anything.

Each collector takes a :class:`PoliteClient` (host allowlist, pacing, cache), so tests inject a
mock transport and no unit test touches the network.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from collections.abc import Iterator
from typing import Any

from vulnscope.core.errors import FetchError
from vulnscope.intel.advisory import Advisory
from vulnscope.intel.http import PoliteClient
from vulnscope.intel.normalise import (
    NormaliseError,
    normalise_ghsa,
    normalise_nvd,
    normalise_osv,
    parse_cwe_catalogue,
)

OSV_API = "https://api.osv.dev/v1/vulns/"
OSV_BULK = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
GHSA_API = "https://api.github.com/advisories"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CWE_CSV = "https://cwe.mitre.org/data/csv/1000.csv.zip"
_ECOSYSTEM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:-]{0,40}$")
_NEXT_LINK = re.compile(r'<([^>]+)>;\s*rel="next"')
_MAX_BULK_BYTES = 512 * 1024 * 1024
_MAX_MEMBER_BYTES = 8 * 1024 * 1024


def _json(body: bytes, what: str) -> Any:
    try:
        return json.loads(body)
    except ValueError as exc:
        raise FetchError(f"{what}: response is not valid JSON") from exc


class OsvCollector:
    def __init__(self, client: PoliteClient) -> None:
        self._client = client

    def fetch(self, vuln_id: str) -> Advisory:
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,64}", vuln_id):
            raise ValueError(f"not a plausible advisory id: {vuln_id!r}")
        response = self._client.get(OSV_API + vuln_id)
        return normalise_osv(_json(response.body, f"OSV {vuln_id}"))

    def fetch_ecosystem(self, ecosystem: str) -> Iterator[Advisory]:
        """Every advisory of one ecosystem from OSV bulk data; malformed members are skipped."""
        if not _ECOSYSTEM.match(ecosystem):
            raise ValueError(f"not a plausible ecosystem name: {ecosystem!r}")
        response = self._client.get(OSV_BULK.format(ecosystem=ecosystem.replace(" ", "%20")))
        if len(response.body) > _MAX_BULK_BYTES:
            raise FetchError("OSV archive is unexpectedly large")
        yield from self.read_archive(response.body)

    @staticmethod
    def read_archive(archive: bytes) -> Iterator[Advisory]:
        try:
            zf = zipfile.ZipFile(io.BytesIO(archive))
        except zipfile.BadZipFile as exc:
            raise FetchError("OSV archive is not a valid zip file") from exc
        with zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                if not info.filename.endswith(".json") or info.file_size > _MAX_MEMBER_BYTES:
                    continue
                try:
                    yield normalise_osv(json.loads(zf.read(info)))
                except (ValueError, NormaliseError):
                    continue  # one bad record must not abort an ecosystem ingest


class GhsaCollector:
    def __init__(self, client: PoliteClient) -> None:
        self._client = client

    def fetch_pages(
        self, *, ecosystem: str | None = None, max_pages: int = 1
    ) -> Iterator[Advisory]:
        """Reviewed advisories, newest first, following ``Link: rel=next`` up to ``max_pages``."""
        params = {"type": "reviewed", "per_page": "100"}
        if ecosystem:
            params["ecosystem"] = ecosystem
        url, query = GHSA_API, params
        for _ in range(max_pages):
            response = self._client.get(url, params=query)
            items = _json(response.body, "GHSA")
            if not isinstance(items, list):
                raise FetchError("GHSA: expected a JSON list")
            for item in items:
                try:
                    yield normalise_ghsa(item)
                except NormaliseError:
                    continue
            link = _NEXT_LINK.search(response.headers.get("link", ""))
            if not link:
                return
            url, query = link.group(1), None


class NvdCollector:
    def __init__(self, client: PoliteClient) -> None:
        self._client = client

    def fetch(self, cve_id: str) -> Advisory | None:
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            raise ValueError(f"not a CVE id: {cve_id!r}")
        response = self._client.get(NVD_API, params={"cveId": cve_id})
        items = _json(response.body, f"NVD {cve_id}").get("vulnerabilities", [])
        return normalise_nvd(items[0]) if items else None


class CweCollector:
    def __init__(self, client: PoliteClient) -> None:
        self._client = client

    def fetch(self) -> dict[str, str]:
        response = self._client.get(CWE_CSV)
        try:
            with zipfile.ZipFile(io.BytesIO(response.body)) as zf:
                name = next(n for n in zf.namelist() if n.endswith(".csv"))
                info = zf.getinfo(name)
                if info.file_size > _MAX_BULK_BYTES:
                    raise FetchError("CWE catalogue is unexpectedly large")
                return parse_cwe_catalogue(zf.read(name).decode("utf-8-sig"))
        except (zipfile.BadZipFile, StopIteration) as exc:
            raise FetchError("CWE catalogue is not a zip containing a CSV") from exc
