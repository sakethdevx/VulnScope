"""Pattern, detector and root-cause models, and the rules that keep snippet-only patterns out."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnscope.core.actors import is_automated_actor
from vulnscope.core.errors import HumanApprovalRequired, InvalidTransition
from vulnscope.corpus.pair import CorpusPair, admitted

Text = Annotated[str, Field(min_length=1)]
Slug = Annotated[str, Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]
MIN_PROSE_CHARS = 40
_NEGATIVE_START = re.compile(
    r"^\s*(no|never|don'?t|do not|must not|cannot|can'?t)\b", re.IGNORECASE
)
_CODE_FENCE = re.compile(r"```|^\s{4,}\S", re.MULTILINE)


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class DataFlowModel(_Closed):
    """Source/sink/sanitiser/propagator framing, or a documented alternative framing."""

    framing: Literal["dataflow", "control_flow", "state"]
    sources: list[Text] = []
    sinks: list[Text] = []
    sanitisers: list[Text] = []
    propagators: list[Text] = []
    note: str | None = None


class MissingCheck(_Closed):
    control: Text  # the control whose absence breaks the invariant
    recognise_when_present: Text


class FrameworkVariation(_Closed):
    framework: Text
    sources: list[Text] = []
    sinks: list[Text] = []
    sanitisers: list[Text] = []


class Remediation(_Closed):
    rank: Annotated[int, Field(ge=1)]
    strategy: Text
    tradeoffs: Text
    from_pairs: list[Text] = []


class CounterExample(_Closed):
    """Looks similar but is not vulnerable; feeds false-positive reduction."""

    description: Text
    why_safe: Text
    pair_id: str | None = None


class Example(_Closed):
    """Illustration and test input, never the definition of the pattern."""

    pair_id: Text
    note: str | None = None


class Provenance(_Closed):
    advisories: list[Text]
    pairs: list[Text]  # corpus pair ids, all from the dev split
    derived_by: Text
    confidence: Literal["low", "medium", "high"]
    limits_of_generalisation: Text


class Pattern(_Closed):
    id: Slug
    title: Text
    cwes: Annotated[list[Annotated[str, Field(pattern=r"^CWE-\d{1,5}$")]], Field(min_length=1)]
    mechanism: Text
    invariant: Text
    preconditions: Annotated[list[Text], Field(min_length=1)]
    model: DataFlowModel
    missing_checks: Annotated[list[MissingCheck], Field(min_length=1)]
    variations: list[FrameworkVariation] = []
    remediation: Annotated[list[Remediation], Field(min_length=1)]
    counter_examples: Annotated[list[CounterExample], Field(min_length=1)]
    examples: list[Example] = []
    provenance: Provenance
    status: Literal["draft", "curated", "rejected"]
    reviewed_by: str | None = None
    reviewed_on: date | None = None


def pattern_problems(pattern: Pattern) -> list[str]:
    """Rules beyond field presence: prose quality, positive invariants, curation, dependencies."""
    out: list[str] = []
    for name in ("mechanism", "invariant"):
        text = getattr(pattern, name)
        if len(text.strip()) < MIN_PROSE_CHARS // (2 if name == "invariant" else 1):
            out.append(f"{name} is too short to explain anything")
        if _CODE_FENCE.search(text):
            out.append(f"{name} contains a code block: a snippet is not a pattern")
    if _NEGATIVE_START.match(pattern.invariant):
        out.append("state the invariant positively (what must hold), not as a prohibition")
    if not pattern.provenance.advisories or not pattern.provenance.pairs:
        out.append("provenance needs at least one advisory and one corpus pair")
    ranks = [r.rank for r in pattern.remediation]
    if len(set(ranks)) != len(ranks):
        out.append("remediation ranks must be unique")
    if pattern.status == "curated":
        if not pattern.reviewed_by or pattern.reviewed_on is None:
            out.append("a curated pattern needs reviewed_by and reviewed_on")
        elif is_automated_actor(pattern.reviewed_by):
            out.append(f"reviewed_by {pattern.reviewed_by!r} looks like an automated actor")
    elif pattern.status == "draft" and (pattern.reviewed_by or pattern.reviewed_on):
        out.append("a draft pattern must not carry reviewed_by or reviewed_on")
    return out


def dev_split_problems(pattern: Pattern, pairs: Mapping[str, CorpusPair]) -> list[str]:
    """Patterns use admitted ``dev`` pairs only; the sealed test split never leaks in."""
    out: list[str] = []
    cited = {*pattern.provenance.pairs, *(e.pair_id for e in pattern.examples)}
    cited |= {c.pair_id for c in pattern.counter_examples if c.pair_id}
    cited |= {p for r in pattern.remediation for p in r.from_pairs}
    for pair_id in sorted(cited):
        pair = pairs.get(pair_id)
        if pair is None:
            out.append(f"pair {pair_id!r} is not in the corpus")
        elif pair.split != "dev":
            out.append(f"pair {pair_id!r} is in the {pair.split} split: patterns use dev only")
        elif not admitted(pair):
            out.append(f"pair {pair_id!r} is not admitted to the benchmark")
    return out


def usable_for_discovery(pattern: Pattern) -> bool:
    """Only curated patterns may drive discovery."""
    return pattern.status == "curated" and not pattern_problems(pattern)


_ALLOWED = {"draft": {"curated", "rejected"}, "curated": {"rejected"}, "rejected": set()}


def transition(pattern: Pattern, to: str, *, by: str, on: date) -> Pattern:
    """Move a pattern along draft -> curated | rejected, curated -> rejected. Humans only."""
    if to not in _ALLOWED[pattern.status]:
        raise InvalidTransition(f"pattern {pattern.id}: {pattern.status} -> {to} is not allowed")
    if is_automated_actor(by) or not by.strip():
        raise HumanApprovalRequired(f"only a human can set a pattern to {to} ({by!r})")
    moved = pattern.model_copy(update={"status": to, "reviewed_by": by, "reviewed_on": on})
    problems = pattern_problems(moved)
    if problems:
        raise InvalidTransition("; ".join(problems))
    return moved


class DetectorEvaluation(_Closed):
    benchmark_version: Text
    precision: float | None = None
    recall: float | None = None
    notes: str | None = None


class Detector(_Closed):
    """A derived artefact implementing a pattern's invariant; evaluated separately."""

    id: Slug
    pattern_id: Slug
    kind: Literal["semgrep", "regex", "ast", "ai_assisted"]
    implements: Text  # how this detector approximates the pattern's invariant
    rule_ref: Text  # path or content hash of the rule; never executed by this module
    evaluation: DetectorEvaluation | None = None


class RootCause(_Closed):
    """Links a corpus pair to the invariant it violated."""

    pair_id: Text
    pattern_id: Slug
    violated_invariant: Text
    proposed_by: Literal["heuristic", "ai", "human"]
    confirmed_by: str | None = None  # a human; heuristic and AI proposals start unconfirmed
    confidence: Literal["low", "medium", "high"]

    def is_confirmed(self) -> bool:
        return bool(self.confirmed_by) and not is_automated_actor(self.confirmed_by or "")


def propose_root_causes(pair: CorpusPair, patterns: list[Pattern]) -> list[RootCause]:
    """Heuristic first pass: curated patterns sharing the pair's CWE; a human confirms."""
    return [
        RootCause(
            pair_id=pair.id,
            pattern_id=p.id,
            violated_invariant=p.invariant,
            proposed_by="heuristic",
            confidence="low",
        )
        for p in sorted(patterns, key=lambda p: p.id)
        if p.status == "curated" and pair.cwe in p.cwes
    ]


def detector_problems(detector: Detector, patterns: Mapping[str, Pattern]) -> list[str]:
    pattern = patterns.get(detector.pattern_id)
    if pattern is None:
        return [f"detector {detector.id}: pattern {detector.pattern_id!r} does not exist"]
    if pattern.status != "curated":
        return [f"detector {detector.id}: pattern {pattern.id} is {pattern.status}, not curated"]
    return []
