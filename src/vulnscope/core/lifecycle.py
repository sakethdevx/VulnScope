"""Finding lifecycle state machine (ARCHITECTURE section 7).

::

    candidate -> evidenced -> human_verified -> report_drafted -> submitted_by_human
        |            |                                                  |
        +------------+--> rejected (human dismissal)                    +-> acknowledged
                                                                        +-> accepted -> fixed
                                                                        +-> rejected | duplicate

The tool never submits anything: ``record_submission`` only records that a *human* did so,
outside the tool. Moves that need judgement (verify, dismiss, record a submission or an
outcome) need a human actor; AI and automated actors raise ``HumanApprovalRequired``.
Every transition produces a :class:`StateEvent` and an audit event.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from vulnscope.core.audit import AuditLog
from vulnscope.core.errors import EvidenceRequired, HumanApprovalRequired, InvalidTransition

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class State(StrEnum):
    CANDIDATE = "candidate"
    EVIDENCED = "evidenced"
    HUMAN_VERIFIED = "human_verified"
    REPORT_DRAFTED = "report_drafted"
    SUBMITTED_BY_HUMAN = "submitted_by_human"
    ACKNOWLEDGED = "acknowledged"
    ACCEPTED = "accepted"
    FIXED = "fixed"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"


#: Every legal edge. Anything else is an ``InvalidTransition``.
TRANSITIONS: dict[State, frozenset[State]] = {
    State.CANDIDATE: frozenset({State.EVIDENCED, State.REJECTED}),
    State.EVIDENCED: frozenset({State.HUMAN_VERIFIED, State.REJECTED}),
    State.HUMAN_VERIFIED: frozenset({State.REPORT_DRAFTED}),
    State.REPORT_DRAFTED: frozenset({State.SUBMITTED_BY_HUMAN}),
    State.SUBMITTED_BY_HUMAN: frozenset(
        {State.ACKNOWLEDGED, State.ACCEPTED, State.REJECTED, State.DUPLICATE}
    ),
    State.ACKNOWLEDGED: frozenset({State.ACCEPTED, State.REJECTED, State.DUPLICATE}),
    State.ACCEPTED: frozenset({State.FIXED}),
    State.FIXED: frozenset(),
    State.REJECTED: frozenset(),
    State.DUPLICATE: frozenset(),
}
OUTCOME_STATES = frozenset(
    {State.ACKNOWLEDGED, State.ACCEPTED, State.FIXED, State.REJECTED, State.DUPLICATE}
)


class ActorKind(StrEnum):
    HUMAN = "human"
    AI = "ai"
    AUTOMATED = "automated"


@dataclass(frozen=True)
class Actor:
    kind: ActorKind
    name: str

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("an actor needs a name")


@dataclass(frozen=True)
class Evidence:
    """One piece of evidence. ``sha256`` is the hash of the stored artefact."""

    description: str
    sha256: str

    def __post_init__(self) -> None:
        if not self.description.strip():
            raise EvidenceRequired("evidence needs a description")
        if not _SHA256.match(self.sha256):
            raise EvidenceRequired("evidence needs a lowercase hex SHA-256 content hash")


@dataclass(frozen=True)
class Verdict:
    """A reviewer's decision. Only a human can record one."""

    confirmed: bool
    rationale: str


@dataclass(frozen=True)
class StateEvent:
    finding_id: str
    from_state: State
    to_state: State
    actor: Actor
    at: datetime
    note: str = ""


@dataclass
class Finding:
    """A finding's lifecycle. Mutated only through its methods."""

    id: str
    audit: AuditLog
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC), repr=False)
    state: State = State.CANDIDATE
    evidence: list[Evidence] = field(default_factory=list)
    verdict: Verdict | None = None
    events: list[StateEvent] = field(default_factory=list)

    # ---- transitions ---------------------------------------------------------------------

    def attach_evidence(self, evidence: Evidence, actor: Actor) -> None:
        """``candidate -> evidenced``. Any actor may attach evidence; the hash is mandatory."""
        self._require_edge(State.EVIDENCED)
        self.evidence.append(evidence)
        self._move(State.EVIDENCED, actor, f"evidence: {evidence.description}")

    def verify(self, verdict: Verdict, actor: Actor) -> None:
        """``evidenced -> human_verified``: needs evidence, a human and a confirming verdict."""
        self._require_edge(State.HUMAN_VERIFIED)
        self._require_human(actor, "verify")
        if not self.evidence:
            raise EvidenceRequired("cannot verify a finding without evidence")
        if not verdict.confirmed:
            raise InvalidTransition(
                "a verdict that does not confirm the finding must use dismiss()"
            )
        if not verdict.rationale.strip():
            raise HumanApprovalRequired("a verdict needs a written rationale")
        self.verdict = verdict
        self._move(State.HUMAN_VERIFIED, actor, verdict.rationale)

    def dismiss(self, actor: Actor, reason: str) -> None:
        """``candidate | evidenced -> rejected``: a human dismisses it."""
        self._require_edge(State.REJECTED)
        self._require_human(actor, "dismiss")
        if not reason.strip():
            raise HumanApprovalRequired("dismissal needs a reason")
        self._move(State.REJECTED, actor, reason)

    def draft_report(self, actor: Actor, *, scope_valid: bool, checklist_passed: bool) -> None:
        """``human_verified -> report_drafted``; the caller supplies the guard/checklist results."""
        self._require_edge(State.REPORT_DRAFTED)
        if not scope_valid:
            raise InvalidTransition("cannot draft a report without a valid, unexpired scope")
        if not checklist_passed:
            raise InvalidTransition("the pre-flight checklist has not passed")
        self._move(State.REPORT_DRAFTED, actor, "report drafted (not sent)")

    def record_submission(self, actor: Actor, note: str) -> None:
        """``report_drafted -> submitted_by_human``: records that a human sent it, elsewhere."""
        self._require_edge(State.SUBMITTED_BY_HUMAN)
        self._require_human(actor, "record a submission")
        self._move(State.SUBMITTED_BY_HUMAN, actor, note)

    def record_outcome(self, outcome: State, actor: Actor, note: str) -> None:
        """Record what the organisation did. A human records it, with a note (e.g. a URL)."""
        if outcome not in OUTCOME_STATES:
            raise InvalidTransition(f"{outcome.value} is not an outcome state")
        self._require_edge(outcome)
        self._require_human(actor, "record an outcome")
        if not note.strip():
            raise HumanApprovalRequired("an outcome needs a note naming its source")
        self._move(outcome, actor, note)

    # ---- internals -----------------------------------------------------------------------

    def _require_edge(self, to: State) -> None:
        if to not in TRANSITIONS[self.state]:
            raise InvalidTransition(f"{self.state.value} -> {to.value} is not a legal transition")

    @staticmethod
    def _require_human(actor: Actor, what: str) -> None:
        if actor.kind is not ActorKind.HUMAN:
            raise HumanApprovalRequired(
                f"only a human can {what} (actor {actor.name!r} is {actor.kind.value})"
            )

    def _move(self, to: State, actor: Actor, note: str) -> None:
        event = StateEvent(self.id, self.state, to, actor, self.clock().astimezone(UTC), note)
        self.audit.record(
            actor=f"{actor.kind.value}:{actor.name}",
            action=f"transition:{self.state.value}->{to.value}",
            target=self.id,
            decision="transition",
            reason=note,
        )
        self.events.append(event)
        self.state = to
