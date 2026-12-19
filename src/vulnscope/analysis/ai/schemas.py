"""Output schemas for prompted tasks. Closed models: unexpected keys are a validation failure."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Text = Annotated[str, Field(min_length=1, max_length=4000)]
Tri = Literal["yes", "no", "unclear"]


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class RootCauseDraft(_Out):
    """A proposed mechanism and invariant for a human to review; never a curated pattern."""

    mechanism: Text
    invariant: Text
    preconditions: Annotated[list[Text], Field(max_length=10)]
    confidence: Literal["low", "medium", "high"]


class TriageAssessment(_Out):
    """Candidate triage: is a guard present, is it reachable? Advisory only."""

    guard_present: Tri
    reachable: Tri
    rationale: Text
    confidence: Literal["low", "medium", "high"]


class Explanation(_Out):
    text: Text
