"""Polite HTTP client for public advisory APIs.

* **Fixed host allowlist.** Only the advisory data sources below can be fetched; anything
  else raises ``HostNotAllowed`` before a request is made. This client can therefore never be
  pointed at a scan target. Redirects are followed manually (at most 3) and every hop is
  re-checked.
* **Polite.** Timeouts, retries with exponential backoff on 429/5xx/transport errors
  (``Retry-After`` honoured, capped), a minimum interval between requests per host (NVD's public
  limit is the strictest), a generic User-Agent, and an on-disk cache for GET requests.
* **No secrets in logs or cache keys.** The optional NVD API key is sent only to the NVD host and
  is never part of a cache key, a log line or an error message.

The transport, sleep and clock are injectable so tests never touch the network or really wait.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from vulnscope.core.errors import FetchError, HostNotAllowed

ALLOWED_HOSTS = frozenset(
    {
        "api.osv.dev",
        "osv-vulnerabilities.storage.googleapis.com",
        "api.github.com",
        "services.nvd.nist.gov",
        "cwe.mitre.org",
    }
)
NVD_HOST = "services.nvd.nist.gov"
#: Minimum seconds between requests to a host. NVD allows 5 requests per 30 s without a key.
DEFAULT_MIN_INTERVAL: Mapping[str, float] = {
    NVD_HOST: 6.0,
    "api.github.com": 1.0,
    "api.osv.dev": 0.2,
}
USER_AGENT = "vulnscope-research-collector/0.1 (public advisory data only)"
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_REDIRECTS = 3
MAX_RETRY_AFTER = 120.0


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    headers: Mapping[str, str]
    from_cache: bool = False


class PoliteClient:
    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        cache_dir: Path | None = None,
        cache_ttl_seconds: float = 3600.0,
        timeout: float = 20.0,
        max_retries: int = 3,
        backoff_seconds: float = 1.0,
        min_interval: Mapping[str, float] | None = None,
        nvd_api_key: str | None = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        self._cache_dir = cache_dir
        self._ttl = cache_ttl_seconds
        self._max_retries = max_retries
        self._backoff = backoff_seconds
        self._min_interval = dict(DEFAULT_MIN_INTERVAL if min_interval is None else min_interval)
        self._api_key = nvd_api_key
        self._sleep = sleep
        self._monotonic = monotonic
        self._wall = wall_clock
        self._last_request: dict[str, float] = {}

    def close(self) -> None:
        self._client.close()

    # ------------------------------------------------------------------ public API

    def get(self, url: str, *, params: Mapping[str, str] | None = None) -> Response:
        full = f"{url}?{urlencode(sorted(params.items()))}" if params else url
        self._check(full)
        cached = self._cache_read(full)
        if cached is not None:
            return cached
        response = self._send("GET", full, None)
        self._cache_write(full, response)
        return response

    def post_json(self, url: str, payload: Mapping[str, object]) -> Response:
        self._check(url)
        return self._send("POST", url, payload)

    # ------------------------------------------------------------------ internals

    @staticmethod
    def _check(url: str) -> str:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or parts.username or parts.password or host not in ALLOWED_HOSTS:
            raise HostNotAllowed(
                f"refusing to fetch {host or url!r}: not an allowed advisory source"
            )
        return host

    def _headers(self, host: str) -> dict[str, str]:
        return {"apiKey": self._api_key} if self._api_key and host == NVD_HOST else {}

    def _pace(self, host: str) -> None:
        interval = self._min_interval.get(host, 0.0)
        last = self._last_request.get(host)
        if interval and last is not None:
            wait = interval - (self._monotonic() - last)
            if wait > 0:
                self._sleep(wait)
        self._last_request[host] = self._monotonic()

    def _send(self, method: str, url: str, payload: Mapping[str, object] | None) -> Response:
        for _hop in range(MAX_REDIRECTS + 1):
            host = self._check(url)
            response = self._with_retries(method, url, payload, host)
            if response.status in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    raise FetchError(f"redirect from {host} without a Location header")
                url = urljoin(url, location)  # re-checked against the allowlist on the next hop
                continue
            if response.status >= 400:
                raise FetchError(f"{host} answered HTTP {response.status}")
            return response
        raise FetchError(f"too many redirects from {host}")

    def _with_retries(
        self, method: str, url: str, payload: Mapping[str, object] | None, host: str
    ) -> Response:
        last_problem = "no attempt made"
        for attempt in range(self._max_retries + 1):
            self._pace(host)
            try:
                raw = self._client.request(method, url, json=payload, headers=self._headers(host))
            except httpx.TransportError as exc:
                last_problem = f"transport error ({type(exc).__name__})"
            else:
                response = Response(raw.status_code, raw.content, dict(raw.headers))
                if response.status not in RETRY_STATUS:
                    return response
                last_problem = f"HTTP {response.status}"
                if attempt < self._max_retries:
                    self._sleep(self._retry_delay(response, attempt))
                    continue
            if attempt < self._max_retries:
                self._sleep(self._backoff * (2**attempt))
        raise FetchError(f"{host}: gave up after {self._max_retries + 1} attempts ({last_problem})")

    def _retry_delay(self, response: Response, attempt: int) -> float:
        header = response.headers.get("retry-after", "")
        if header.isdigit():
            return min(float(header), MAX_RETRY_AFTER)
        return self._backoff * (2**attempt)

    # ------------------------------------------------------------------ cache (GET only)

    def _cache_path(self, url: str) -> Path | None:
        if self._cache_dir is None:
            return None
        return self._cache_dir / (hashlib.sha256(url.encode()).hexdigest() + ".json")

    def _cache_read(self, url: str) -> Response | None:
        path = self._cache_path(url)
        if path is None or not path.exists():
            return None
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            if self._wall() - entry["stored_at"] > self._ttl:
                return None
            return Response(
                entry["status"], bytes.fromhex(entry["body_hex"]), entry["headers"], True
            )
        except (OSError, ValueError, KeyError):
            return None  # a damaged cache entry is just a miss

    def _cache_write(self, url: str, response: Response) -> None:
        path = self._cache_path(url)
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "stored_at": self._wall(),
            "status": response.status,
            "body_hex": response.body.hex(),
            "headers": {k: v for k, v in response.headers.items() if k.lower() == "link"},
        }
        path.write_text(json.dumps(entry), encoding="utf-8")
