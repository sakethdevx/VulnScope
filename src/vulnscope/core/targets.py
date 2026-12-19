"""Canonical forms for the things a scope manifest can name.

Normalising before comparing is part of the security model (ARCHITECTURE section 6.2): ``HTTPS://Example.ORG.:443/a/../b``
and ``https://example.org/b`` must be recognised as the same place, and a path that climbs out of an
allowed prefix must never be mistaken for one inside it. Anything ambiguous raises
``ScopeViolation``
or ``ManifestError`` rather than being guessed at.

Repository paths are compared case-sensitively. That is deliberately stricter than some git hosts;
the only cost of a mismatch is a refusal.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from vulnscope.core.errors import ManifestError, ScopeViolation

_DEFAULT_PORTS = {"http": 80, "https": 443}
_ENCODED_SEPARATOR = re.compile(r"%2f|%5c", re.IGNORECASE)
_HOST_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)


@dataclass(frozen=True)
class HostEntry:
    """An allowlisted host. ``port`` is ``None`` for "the default ports 80 and 443 only"."""

    host: str
    port: int | None = None

    def matches(self, scheme: str, host: str, port: int) -> bool:
        if host != self.host:
            return False
        if self.port is None:
            return port == _DEFAULT_PORTS.get(scheme)
        return port == self.port


@dataclass(frozen=True)
class WebTarget:
    """A canonical http(s) location."""

    scheme: str
    host: str
    port: int
    path: str


def _climbs_above_root(path: str) -> bool:
    depth = 0
    for seg in path.split("/"):
        if seg == "..":
            depth -= 1
            if depth < 0:
                return True
        elif seg not in ("", "."):
            depth += 1
    return False


def _clean_host(raw: str) -> str:
    host = raw.strip().lower().rstrip(".")
    if not host or not _HOST_RE.match(host):
        raise ScopeViolation(f"not a plain host name: {raw!r}")
    return host


def parse_host_entry(raw: str) -> HostEntry:
    """Parse a manifest ``hosts`` item: ``example.org`` or ``example.org:8443`` (no wildcards)."""
    if not isinstance(raw, str) or any(c in raw for c in "/*?#@ \t"):
        raise ManifestError(f"host entry must be a bare host or host:port, got {raw!r}")
    host_part, sep, port_part = raw.strip().partition(":")
    try:
        host = _clean_host(host_part)
    except ScopeViolation as exc:
        raise ManifestError(str(exc)) from exc
    if not sep:
        return HostEntry(host)
    if not port_part.isdigit() or not 0 < int(port_part) < 65536:
        raise ManifestError(f"invalid port in host entry {raw!r}")
    return HostEntry(host, int(port_part))


def normalise_repository(url: str) -> str:
    """Canonical ``https://host/owner/name`` form (no ``.git``, trailing slash, default port)."""
    parts = urlsplit(url.strip())
    if parts.scheme.lower() != "https":
        raise ScopeViolation(f"repository must be an https URL: {url!r}")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ScopeViolation(
            f"repository URL must not carry credentials, query or fragment: {url!r}"
        )
    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeViolation(f"invalid port in {url!r}") from exc
    host = _clean_host(parts.hostname or "")
    path = unquote(parts.path)
    if "\\" in path or any(seg in ("..", ".") for seg in path.split("/")):
        raise ScopeViolation(f"ambiguous path in {url!r}")
    path = "/" + "/".join(seg for seg in path.split("/") if seg)
    path = path.removesuffix(".git")
    if path == "/":
        raise ScopeViolation(f"repository URL has no path: {url!r}")
    netloc = host if port in (None, 443) else f"{host}:{port}"
    return f"https://{netloc}{path}"


def normalise_web_target(url: str) -> WebTarget:
    """Canonicalise an http(s) URL; refuse credentials and any path that is not unambiguous."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise ScopeViolation(f"only http and https targets are supported: {url!r}")
    if parts.username or parts.password:
        raise ScopeViolation(f"URL must not carry credentials: {url!r}")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeViolation(f"invalid port in {url!r}") from exc
    host = _clean_host(parts.hostname or "")
    if _ENCODED_SEPARATOR.search(parts.path):
        raise ScopeViolation(f"encoded path separator in {url!r}")
    raw_path = unquote(parts.path) or "/"
    if "\\" in raw_path or "\x00" in raw_path or _climbs_above_root(raw_path):
        raise ScopeViolation(f"ambiguous or escaping path in {url!r}")
    path = posixpath.normpath(raw_path)
    if raw_path.endswith("/") and path != "/":
        path += "/"
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    return WebTarget(scheme, host, port or _DEFAULT_PORTS[scheme], path)


def normalise_path_prefix(raw: str) -> str:
    """Canonical manifest path prefix: absolute, no dot segments, no trailing slash."""
    if not isinstance(raw, str) or not raw.startswith("/") or "\\" in raw:
        raise ManifestError(f"path entry must start with '/': {raw!r}")
    if any(seg in ("..", ".") for seg in unquote(raw).split("/")):
        raise ManifestError(f"path entry must not contain dot segments: {raw!r}")
    cleaned = "/" + "/".join(seg for seg in raw.split("/") if seg)
    return cleaned


def path_within(path: str, prefix: str) -> bool:
    """True if ``path`` equals ``prefix`` or lies below it on a segment boundary."""
    if prefix == "/":
        return True
    trimmed = path.rstrip("/") or "/"
    return trimmed == prefix or trimmed.startswith(prefix + "/")
