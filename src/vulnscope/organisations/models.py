"""Closed Pydantic models for organisation records, schema v0.2.

Structure and value types only. Rules that span fields or need today's date live in ``rules.py``.
Every model forbids unknown keys, so a typo, or a stored ``effective_commitment``, fails loudly.
Enums are ``Literal`` types and strict mode is on: no coercion, so ``yes``/``0``/``"true"`` are
rejected where a tri-state is required.
"""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StrictBool, StrictInt

SCHEMA_VERSION = "0.2"
Slug = Annotated[str, Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]
Text = Annotated[str, Field(min_length=1)]


def _tri_state(value: Any) -> Any:
    if isinstance(value, bool) or value == "unknown":
        return value
    raise ValueError("use true, false or unknown")


def _number_or_unknown(value: Any) -> Any:
    if (
        isinstance(value, int) and not isinstance(value, bool) and value >= 0
    ) or value == "unknown":
        return value
    raise ValueError("use a non-negative whole number or unknown")


Tri = Annotated[StrictBool | Literal["unknown"], BeforeValidator(_tri_state)]
NumberOrUnknown = Annotated[StrictInt | Literal["unknown"], BeforeValidator(_number_or_unknown)]

MechanismType = Literal[
    "hall_of_fame",
    "advisory_credit",
    "cve_credit",
    "acknowledgements_page",
    "letter_of_recognition",
    "swag",
    "bounty",
    "other",
]
Commitment = Literal["explicit", "discretionary", "absent", "unknown"]
SourceKind = Literal[
    "security_policy",
    "security_txt",
    "bounty_program",
    "vdp_platform",
    "advisory_feed",
    "hall_of_fame",
    "terms_document",
    "pgp_key",
    "other",
]
RetrievalStatus = Literal["read_complete", "read_partial", "unreadable", "not_attempted"]


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Identity(_Closed):
    id: Slug
    name: Text
    kind: Literal["open-source-project", "company", "foundation", "government", "other"]
    homepage: Text
    ecosystems: list[Text]


class PolicySource(_Closed):
    kind: SourceKind
    url: Text
    retrieval_status: RetrievalStatus
    attempted_on: date | None
    retrieved_on: date | None
    retrieval_note: str | None
    content_sha256: str | None
    human_read_on: date | None


class DisclosurePolicy(_Closed):
    policy_url: Text
    coordinated_disclosure: Tri
    disclosure_window_days: NumberOrUnknown
    public_disclosure_permitted: Literal[
        "permitted", "conditional", "restricted", "forbidden", "unknown"
    ]
    safe_harbour: Literal["explicit", "implied", "absent", "unknown"]
    safe_harbour_quote: str | None
    requires_nda: Tri
    requires_account_or_platform: Tri


class Mechanism(_Closed):
    id: Slug
    type: MechanismType
    commitment: Commitment
    conditions: str | None
    depends_on: list[Slug]
    conflicts_with: list[Slug]
    tiers: list[Text]
    opt_out_of_credit: Tri
    source_url: Text
    quote: str | None
    retrieved_on: date | None


class Period(_Closed):
    as_printed: Text
    starts_on: date
    ends_on: date


class Acknowledgement(_Closed):
    kind: MechanismType
    url: Text
    published_on: date | None
    published_period: Period | None
    credited_as: Text
    subject: str | None
    independent: Tri
    observed_on: date


class Asset(_Closed):
    asset: Text
    mode: Literal["whitebox", "blackbox", "unspecified"]
    quote: Text
    source_url: Text
    notes: str | None


class Exclusion(_Closed):
    kind: Literal["asset", "environment", "report_type", "vulnerability_class"]
    item: Text
    quote: Text
    source_url: Text
    notes: str | None


class ProhibitedActivity(_Closed):
    activity: Slug
    quote: Text
    source_url: Text


class EligibilityCondition(_Closed):
    kind: Literal[
        "age",
        "employment",
        "individual_only",
        "first_reporter",
        "declaration",
        "prior_conduct",
        "payment_method",
        "other",
    ]
    quote: Text
    source_url: Text
    notes: str | None


class Channel(_Closed):
    kind: Literal["email", "form", "platform", "github-advisory", "other"]
    address_or_url: Text
    encrypted: Tri


class ResponseTargets(_Closed):
    ack_days: NumberOrUnknown
    triage_days: NumberOrUnknown
    fix_days: NumberOrUnknown


class ResponseStatement(_Closed):
    stage: Literal["acknowledgement", "triage", "first_response", "fix", "unspecified"]
    days: NumberOrUnknown
    day_type: Literal["calendar", "working", "unspecified"]
    strength: Literal["commitment", "best_effort", "advice"]
    quote: Text
    source_url: Text


class Reporting(_Closed):
    channels_status: Literal["listed", "none_published", "unassessed"]
    channels: list[Channel]
    pgp_fingerprint: str | None
    pgp_key_url: str | None
    expected_content: list[Text]
    language: Text
    response_targets: ResponseTargets
    response_statements: list[ResponseStatement]


class ResponsivenessEvidence(_Closed):
    url: Text
    metric: Text
    value: Text
    observed_on: date


class BlockerOverride(_Closed):
    by: Text
    on: date
    reason: Text


class Blocker(_Closed):
    code: Slug
    quote: Text
    source_url: Text
    override: BlockerOverride | None


class CorrectionEntry(_Closed):
    logged_on: date
    found_on: date | None
    kind: Literal["reader_error", "policy_change", "undetermined"]
    field: Text
    was: Text
    now: Text
    found_by: Literal["ai_assisted_reconciliation", "human_review"]
    source_url: str | None
    evidence: str | None


class Verification(_Closed):
    status: Literal["draft", "verified"]
    verified_by: str | None
    verified_on: date | None
    max_age_days: Annotated[int, Field(strict=True, ge=1)]
    next_review_due: date | None
    prepared_with_ai: Tri
    notes: str | None


class OrganisationRecord(_Closed):
    """One organisation's research record. Immutable once loaded."""

    schema_version: Literal["0.2"]
    identity: Identity
    policy_sources: list[PolicySource]
    disclosure_policy: DisclosurePolicy
    recognition_mechanisms: list[Mechanism]
    prior_acknowledgements: list[Acknowledgement]
    permitted_assets: list[Asset]
    exclusions: list[Exclusion]
    prohibited_activities: list[ProhibitedActivity]
    eligibility_conditions: list[EligibilityCondition]
    reporting: Reporting
    responsiveness_evidence: list[ResponsivenessEvidence]
    blockers: list[Blocker]
    correction_log: list[CorrectionEntry]
    verification: Verification
