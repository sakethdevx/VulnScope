"""Normalisers: raw public-API JSON -> ``Advisory``. Pure functions; no network, no files.

Input is untrusted third-party data: every accessor tolerates missing or wrongly typed fields and a
malformed record raises ``NormaliseError`` instead of guessing.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from vulnscope.core.errors import VulnScopeError
from vulnscope.intel.advisory import Advisory, AffectedRange, Credit, FixReference, Severity

_COMMIT_URL = re.compile(
    r"^(?P<repo>https://(?:github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/]+?)(?:\.git)?"
    r"/(?:-/)?commits?/(?P<sha>[0-9a-f]{40})(?:[/?#].*)?$",
    re.IGNORECASE,
)
_CWE = re.compile(r"^(?:CWE-)?(\d{1,5})$", re.IGNORECASE)


class NormaliseError(VulnScopeError):
    """A source record is too malformed to normalise."""


def parse_time(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp (``Z`` allowed); naive values are taken as UTC."""
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise NormaliseError(f"timestamp must be a string, got {type(value).__name__}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise NormaliseError(f"bad timestamp {value!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def normalise_cwe(value: Any) -> str | None:
    """``79``, ``'cwe-79'`` and ``'CWE-79'`` -> ``'CWE-79'``; placeholders and junk -> ``None``."""
    match = _CWE.match(str(value).strip()) if value is not None else None
    return f"CWE-{int(match.group(1))}" if match else None


def commit_from_url(url: str) -> tuple[str, str] | None:
    """``(repo_url, sha)`` if ``url`` points at a single commit on a known forge."""
    match = _COMMIT_URL.match(url.strip())
    return (match["repo"], match["sha"].lower()) if match else None


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _unique(items: Iterable[Any]) -> tuple[Any, ...]:
    return tuple(dict.fromkeys(items))


def _fix_from_url(url: str, origin: str) -> FixReference:
    found = commit_from_url(url)
    return FixReference(
        url=url, commit=found[1] if found else None, repo=found[0] if found else None, origin=origin
    )


# ------------------------------------------------------------------------------------ OSV


def normalise_osv(data: Any) -> Advisory:
    """OSV schema (https://ossf.github.io/osv-schema/); GHSA advisories are also served this way."""
    raw = _dict(data)
    osv_id = _str(raw.get("id"))
    if not osv_id:
        raise NormaliseError("OSV record has no id")
    affected: list[AffectedRange] = []
    fixes: list[FixReference] = []
    for entry in map(_dict, _list(raw.get("affected"))):
        package = _dict(entry.get("package"))
        for rng in map(_dict, _list(entry.get("ranges"))):
            events = list(map(_dict, _list(rng.get("events"))))
            introduced = [str(e["introduced"]) for e in events if "introduced" in e]
            fixed = [str(e["fixed"]) for e in events if "fixed" in e]
            last = [str(e["last_affected"]) for e in events if "last_affected" in e]
            repo = _str(rng.get("repo"))
            affected.append(
                AffectedRange(
                    ecosystem=_str(package.get("ecosystem")),
                    package=_str(package.get("name")),
                    repo=repo,
                    range_type=_str(rng.get("type")),
                    introduced=tuple(introduced),
                    fixed=tuple(fixed),
                    last_affected=tuple(last),
                )
            )
            if _str(rng.get("type")) == "GIT" and repo:
                for sha in fixed:
                    if re.fullmatch(r"[0-9a-fA-F]{40}", sha):
                        fixes.append(
                            FixReference(
                                url=f"{repo.removesuffix('.git')}/commit/{sha.lower()}",
                                commit=sha.lower(), repo=repo, origin="osv:range",
                            )
                        )  # fmt: skip
    references: list[str] = []
    for ref in map(_dict, _list(raw.get("references"))):
        url = _str(ref.get("url"))
        if url:
            references.append(url)
            if ref.get("type") == "FIX":
                fixes.append(_fix_from_url(url, "osv:reference"))
    db_specific = _dict(raw.get("database_specific"))
    cwes = [normalise_cwe(c) for c in _list(db_specific.get("cwe_ids"))]
    severities = [
        Severity(scheme=str(s["type"]), value=str(s["score"]))
        for s in map(_dict, _list(raw.get("severity")))
        if s.get("type") and s.get("score")
    ]
    credits = [
        Credit(name=name, role=_str(c.get("type")))
        for c in map(_dict, _list(raw.get("credits")))
        if (name := _str(c.get("name")))
    ]
    return Advisory(
        id=osv_id,
        sources=("osv",),
        aliases=_unique(a for a in map(_str, _list(raw.get("aliases"))) if a and a != osv_id),
        summary=_str(raw.get("summary")),
        details=_str(raw.get("details")),
        cwes=tuple(sorted({c for c in cwes if c})),
        affected=_unique(affected),
        fixes=_unique(fixes),
        severities=_unique(severities),
        credits=_unique(credits),
        references=_unique(references),
        published=parse_time(raw.get("published")),
        modified=parse_time(raw.get("modified")),
        withdrawn=parse_time(raw.get("withdrawn")),
    )


# ----------------------------------------------------------------------------------- GHSA


def normalise_ghsa(data: Any) -> Advisory:
    """GitHub REST ``/advisories`` item."""
    raw = _dict(data)
    ghsa_id = _str(raw.get("ghsa_id"))
    if not ghsa_id:
        raise NormaliseError("GHSA record has no ghsa_id")
    aliases = [_str(raw.get("cve_id"))]
    aliases += [_str(i.get("value")) for i in map(_dict, _list(raw.get("identifiers")))]
    affected = []
    for vuln in map(_dict, _list(raw.get("vulnerabilities"))):
        package = _dict(vuln.get("package"))
        patched = _str(vuln.get("first_patched_version"))
        affected.append(
            AffectedRange(
                ecosystem=_str(package.get("ecosystem")),
                package=_str(package.get("name")),
                range_type=_str(vuln.get("vulnerable_version_range")),
                fixed=(patched,) if patched else (),
            )
        )
    cwes = [normalise_cwe(_dict(c).get("cwe_id")) for c in _list(raw.get("cwes"))]
    references = [r for r in map(_str, _list(raw.get("references"))) if r]
    severities: list[Severity] = []
    cvss = _dict(raw.get("cvss"))
    if _str(cvss.get("vector_string")):
        score = cvss.get("score")
        severities.append(
            Severity(
                scheme="CVSS", value=str(cvss["vector_string"]),
                score=float(score) if isinstance(score, int | float) else None,
            )
        )  # fmt: skip
    elif _str(raw.get("severity")):
        severities.append(Severity(scheme="label", value=str(raw["severity"])))
    credits = [
        Credit(name=name, role=_str(c.get("type")))
        for c in map(_dict, _list(raw.get("credits")))
        if (name := _str(_dict(c.get("user")).get("login")))
    ]
    return Advisory(
        id=ghsa_id,
        sources=("ghsa",),
        aliases=_unique(a for a in aliases if a and a != ghsa_id),
        summary=_str(raw.get("summary")),
        details=_str(raw.get("description")),
        cwes=tuple(sorted({c for c in cwes if c})),
        affected=_unique(affected),
        fixes=_unique(_fix_from_url(u, "ghsa:reference") for u in references if commit_from_url(u)),
        severities=_unique(severities),
        credits=_unique(credits),
        references=_unique(references),
        published=parse_time(raw.get("published_at")),
        modified=parse_time(raw.get("updated_at")),
        withdrawn=parse_time(raw.get("withdrawn_at")),
    )


# ------------------------------------------------------------------------------------ NVD


def normalise_nvd(data: Any) -> Advisory:
    """NVD API 2.0 vulnerability item (``{"cve": {...}}`` or the inner object)."""
    raw = _dict(_dict(data).get("cve") or data)
    cve_id = _str(raw.get("id"))
    if not cve_id:
        raise NormaliseError("NVD record has no id")
    descriptions = [_dict(d) for d in _list(raw.get("descriptions"))]
    english = next((_str(d.get("value")) for d in descriptions if d.get("lang") == "en"), None)
    cwes = [
        normalise_cwe(_dict(d).get("value"))
        for w in map(_dict, _list(raw.get("weaknesses")))
        for d in _list(w.get("description"))
    ]
    references, fixes = [], []
    for ref in map(_dict, _list(raw.get("references"))):
        url = _str(ref.get("url"))
        if not url:
            continue
        references.append(url)
        if "Patch" in _list(ref.get("tags")) or commit_from_url(url):
            fixes.append(_fix_from_url(url, "nvd:patch"))
    severities = []
    for key, items in _dict(raw.get("metrics")).items():
        for item in map(_dict, _list(items)):
            cvss = _dict(item.get("cvssData"))
            if _str(cvss.get("vectorString")):
                score = cvss.get("baseScore")
                severities.append(
                    Severity(
                        scheme=key, value=str(cvss["vectorString"]),
                        score=float(score) if isinstance(score, int | float) else None,
                    )
                )  # fmt: skip
    status = _str(raw.get("vulnStatus"))
    return Advisory(
        id=cve_id,
        sources=("nvd",),
        summary=english,
        details=None,
        cwes=tuple(sorted({c for c in cwes if c})),
        fixes=_unique(fixes),
        severities=_unique(severities),
        references=_unique(references),
        published=parse_time(raw.get("published")),
        modified=parse_time(raw.get("lastModified")),
        withdrawn=parse_time(raw.get("lastModified")) if status == "Rejected" else None,
    )


# ------------------------------------------------------------------------------------ CWE


def parse_cwe_catalogue(text: str) -> dict[str, str]:
    """Parse MITRE's CWE CSV (``CWE-ID``, ``Name`` columns) into ``{'CWE-79': 'name'}``."""
    reader = csv.DictReader(io.StringIO(text))
    catalogue: dict[str, str] = {}
    for row in reader:
        cwe = normalise_cwe(row.get("CWE-ID"))
        name = _str(row.get("Name"))
        if cwe and name:
            catalogue[cwe] = name
    return catalogue
