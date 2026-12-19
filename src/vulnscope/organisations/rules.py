"""Cross-field rules for organisation records (schema "Phase 1b validation requirements").

``problems(record, stem, today)`` returns every violation as a readable string; an empty list means
the record is acceptable. Pure: it reads the record and ``today`` only.

Not implemented here, by design: the *append-only* check of ``correction_log`` against the previous
git revision (needs history; a review/CI step) and nothing that could set ``human_read_on``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import date

from vulnscope.organisations.effective import STRENGTH, effective_commitments
from vulnscope.organisations.models import OrganisationRecord

_AUTOMATED_MARKERS = re.compile(
    r"\b(ai|bot|system|claude|assistant|gpt|llm|automated|script)\b", re.IGNORECASE
)
READ_STATES = {"read_complete", "read_partial"}


def is_automated_actor(name: str) -> bool:
    return bool(_AUTOMATED_MARKERS.search(name))


def _future(label: str, value: date | None, today: date) -> Iterable[str]:
    if value is not None and value > today:
        yield f"{label} is in the future ({value})"


def relationship_problems(record: OrganisationRecord) -> list[str]:
    """Rule 11: ids, references, self references, cycles and reciprocal same-type conflicts."""
    out: list[str] = []
    mechanisms = record.recognition_mechanisms
    ids = [m.id for m in mechanisms]
    out += [
        f"mechanism id {i!r} is not unique" for i in sorted({i for i in ids if ids.count(i) > 1})
    ]
    by_id = {m.id: m for m in mechanisms}
    for m in mechanisms:
        for field in ("depends_on", "conflicts_with"):
            for ref in getattr(m, field):
                if ref == m.id:
                    out.append(f"mechanism {m.id!r} lists itself in {field}")
                elif ref not in by_id:
                    out.append(f"mechanism {m.id!r} {field} names missing id {ref!r}")
        both = set(m.depends_on) & set(m.conflicts_with)
        out += [
            f"mechanism {m.id!r} both depends on and conflicts with {i!r}" for i in sorted(both)
        ]
        for ref in m.conflicts_with:
            other = by_id.get(ref)
            if other is None or ref == m.id:
                continue
            if m.id not in other.conflicts_with:
                out.append(f"conflict {m.id!r} -> {ref!r} is not reciprocal")
            if other.type != m.type:
                out.append(f"conflict {m.id!r} / {ref!r} links different types")
    cycle = _find_cycle({m.id: [d for d in m.depends_on if d in by_id] for m in mechanisms})
    if cycle:
        out.append("depends_on cycle: " + " -> ".join(cycle))
    return out


def _find_cycle(graph: dict[str, list[str]]) -> list[str] | None:
    state: dict[str, int] = {}  # 1 = on stack, 2 = done
    path: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        path.append(node)
        for nxt in graph.get(node, []):
            if state.get(nxt) == 1:
                return [*path[path.index(nxt) :], nxt]
            if nxt not in state and (found := visit(nxt)):
                return found
        path.pop()
        state[node] = 2
        return None

    for start in graph:
        if start not in state and (found := visit(start)):
            return found
    return None


def problems(record: OrganisationRecord, stem: str, today: date) -> list[str]:
    out: list[str] = []
    ver = record.verification
    sources = {s.url: s for s in record.policy_sources}

    if record.identity.id != stem:
        out.append(f"identity.id {record.identity.id!r} must equal the file name {stem!r}")

    # --- dates may not be in the future (rule 5)
    for s in record.policy_sources:
        for name in ("attempted_on", "retrieved_on", "human_read_on"):
            out += _future(f"policy_sources[{s.url}].{name}", getattr(s, name), today)
    for m in record.recognition_mechanisms:
        out += _future(f"mechanism {m.id}.retrieved_on", m.retrieved_on, today)
    for a in record.prior_acknowledgements:
        out += _future(f"acknowledgement {a.url}.observed_on", a.observed_on, today)
        out += _future(f"acknowledgement {a.url}.published_on", a.published_on, today)
        if a.published_period:
            out += _future(
                f"acknowledgement {a.url} period.starts_on", a.published_period.starts_on, today
            )
    for r in record.responsiveness_evidence:
        out += _future(f"responsiveness {r.url}.observed_on", r.observed_on, today)
    for e in record.correction_log:
        out += _future("correction_log.logged_on", e.logged_on, today)
        out += _future("correction_log.found_on", e.found_on, today)
        if e.found_on and e.found_on > e.logged_on:
            out.append(f"correction_log entry for {e.field}: found_on is after logged_on")
    out += _future("verification.verified_on", ver.verified_on, today)

    # --- source retrieval (rule 8)
    for s in record.policy_sources:
        label = f"policy_sources[{s.url}]"
        st = s.retrieval_status
        if st in READ_STATES and not (s.attempted_on and s.retrieved_on):
            out.append(f"{label}: {st} needs attempted_on and retrieved_on")
        if st in {"read_partial", "unreadable"} and not (s.retrieval_note or "").strip():
            out.append(f"{label}: {st} needs a retrieval_note")
        if st == "unreadable" and (s.retrieved_on or not s.attempted_on):
            out.append(f"{label}: unreadable needs attempted_on and a null retrieved_on")
        if st == "not_attempted" and (s.attempted_on or s.retrieved_on):
            out.append(f"{label}: not_attempted must have null attempted_on and retrieved_on")
        if s.human_read_on and st not in READ_STATES:
            out.append(f"{label}: human_read_on is set but the source was not read")
    urls = [s.url for s in record.policy_sources]
    out += [
        f"policy_sources lists {u!r} twice" for u in sorted({u for u in urls if urls.count(u) > 1})
    ]

    # --- every claim with a quote cites a source that was read
    def cites(label: str, url: str) -> None:
        src = sources.get(url)
        if src is None:
            out.append(f"{label}: source_url {url!r} is not in policy_sources")
        elif src.retrieval_status not in READ_STATES:
            out.append(f"{label}: cited source {url!r} was not read ({src.retrieval_status})")

    for m in record.recognition_mechanisms:
        label = f"mechanism {m.id}"
        if m.commitment in {"explicit", "discretionary"}:
            if not (m.quote and m.quote.strip()):
                out.append(f"{label}: {m.commitment} needs a quote")
            if m.retrieved_on is None:
                out.append(f"{label}: {m.commitment} needs retrieved_on")
        elif m.quote is not None:
            out.append(f"{label}: {m.commitment} must have quote: null")
        if m.commitment in {"absent"} and m.retrieved_on is None:
            out.append(f"{label}: absent needs retrieved_on")
        if m.quote or m.commitment != "unknown":
            cites(label, m.source_url)
    for a in record.permitted_assets:
        cites(f"asset {a.asset}", a.source_url)
    for x in record.exclusions:
        cites(f"exclusion {x.item}", x.source_url)
    for p in record.prohibited_activities:
        cites(f"prohibited activity {p.activity}", p.source_url)
    for c in record.eligibility_conditions:
        cites(f"eligibility {c.kind}", c.source_url)
    for st in record.reporting.response_statements:
        cites("response statement", st.source_url)
    for b in record.blockers:
        cites(f"blocker {b.code}", b.source_url)

    # --- disclosure
    d = record.disclosure_policy
    if d.safe_harbour in {"explicit", "implied"}:
        if not (d.safe_harbour_quote and d.safe_harbour_quote.strip()):
            out.append(f"safe_harbour {d.safe_harbour} needs safe_harbour_quote")
        cites("safe_harbour", d.policy_url)
    elif d.safe_harbour_quote:
        out.append("safe_harbour_quote is set but safe_harbour is not explicit or implied")

    # --- reporting (rule 9)
    r = record.reporting
    if r.channels_status == "listed" and not r.channels:
        out.append("reporting.channels_status 'listed' needs at least one channel")
    if r.channels_status != "listed" and r.channels:
        out.append(f"reporting.channels_status {r.channels_status!r} requires channels: []")
    if r.channels_status == "none_published" and not any(
        b.code == "no-reporting-channel" for b in record.blockers
    ):
        out.append("channels_status 'none_published' needs a 'no-reporting-channel' blocker")

    # --- acknowledgements (rule 10)
    for a in record.prior_acknowledgements:
        if (a.published_on is None) == (a.published_period is None):
            out.append(
                f"acknowledgement {a.url}: set exactly one of published_on / published_period"
            )
        if a.published_period and a.published_period.starts_on > a.published_period.ends_on:
            out.append(f"acknowledgement {a.url}: period starts after it ends")

    out += relationship_problems(record)

    # --- correction log (rule 12, except the git-history check)
    for e in record.correction_log:
        if e.kind in {"reader_error", "policy_change"} and not (e.evidence and e.evidence.strip()):
            out.append(f"correction_log {e.field}: {e.kind} needs evidence")
        if e.found_by == "human_review":
            human_read = e.source_url in sources and sources[e.source_url].human_read_on
            if not (ver.verified_by or human_read):
                out.append(f"correction_log {e.field}: human_review has no human on record")

    # --- verification (rule 7)
    if ver.status == "draft":
        if ver.verified_by or ver.verified_on:
            out.append("a draft record must have null verified_by and verified_on")
    else:
        out += _verified_problems(record, sources)
    if ver.verified_by and is_automated_actor(ver.verified_by):
        out.append(f"verified_by {ver.verified_by!r} looks like an automated actor")
    return out


def _verified_problems(record: OrganisationRecord, sources: dict) -> list[str]:
    out: list[str] = []
    ver = record.verification
    if not ver.verified_by or ver.verified_on is None:
        out.append("status verified needs verified_by and verified_on")
    if not record.policy_sources:
        out.append("status verified needs at least one policy source")
    cited: set[str] = {
        m.source_url for m in record.recognition_mechanisms if m.commitment != "unknown" or m.quote
    }
    cited |= {a.source_url for a in record.permitted_assets}
    cited |= {x.source_url for x in record.exclusions} | {
        p.source_url for p in record.prohibited_activities
    }
    cited |= {c.source_url for c in record.eligibility_conditions}
    cited |= {s.source_url for s in record.reporting.response_statements}
    cited |= {b.source_url for b in record.blockers}
    for url in sorted(cited):
        src = sources.get(url)
        if src is None:
            continue  # reported by the citation rule
        if src.retrieval_status != "read_complete":
            out.append(f"verified: cited source {url!r} is not read_complete")
        if src.human_read_on is None:
            out.append(f"verified: cited source {url!r} has no human_read_on")
        elif ver.verified_on and ver.verified_on < src.human_read_on:
            out.append(f"verified: verified_on is earlier than human_read_on of {url!r}")
    for s in record.policy_sources:
        if s.human_read_on and ver.verified_on and ver.verified_on < s.human_read_on:
            out.append(f"verified: verified_on is earlier than human_read_on of {s.url!r}")
    return sorted(set(out))


__all__ = ["READ_STATES", "STRENGTH", "effective_commitments", "is_automated_actor", "problems"]
