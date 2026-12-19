"""Compile a curated pattern into a Semgrep taint rule (a derived detector).

The rule's sources, sinks and sanitisers come from the pattern's own model and framework
variations. They must already be valid Semgrep patterns; this module does not invent any. A pattern
with no usable source/sink framing cannot be compiled (control-flow and state patterns need a
hand-written detector).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import yaml

from vulnscope.core.errors import VulnScopeError
from vulnscope.patterns.models import Detector, Pattern, usable_for_discovery


class CannotCompile(VulnScopeError):
    """The pattern is not usable for discovery or cannot be expressed as a taint rule."""


@dataclass(frozen=True)
class CompiledDetector:
    detector: Detector
    rule_text: str

    @property
    def rule_hash(self) -> str:
        return hashlib.sha256(self.rule_text.encode("utf-8")).hexdigest()


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(i.strip() for i in items if i.strip()))


def compile_semgrep(
    pattern: Pattern, *, languages: list[str], rule_ref: str, include_variations: bool = True
) -> CompiledDetector:
    if not usable_for_discovery(pattern):
        raise CannotCompile(
            f"pattern {pattern.id} is {pattern.status}; only curated patterns compile"
        )
    if pattern.model.framing != "dataflow":
        raise CannotCompile(f"pattern {pattern.id} uses {pattern.model.framing} framing")
    if not languages:
        raise CannotCompile("a rule needs at least one language")
    sources, sinks = list(pattern.model.sources), list(pattern.model.sinks)
    sanitisers = list(pattern.model.sanitisers)
    if include_variations:
        for v in pattern.variations:
            sources += v.sources
            sinks += v.sinks
            sanitisers += v.sanitisers
    sources, sinks, sanitisers = _unique(sources), _unique(sinks), _unique(sanitisers)
    if not sources or not sinks:
        raise CannotCompile(f"pattern {pattern.id} has no source/sink pair to build a rule from")
    rule: dict = {
        "id": f"vulnscope.{pattern.id}",
        "mode": "taint",
        "languages": sorted(languages),
        "severity": "WARNING",
        "message": f"Possible violation of: {pattern.invariant}",
        "metadata": {"vulnscope_pattern": pattern.id, "cwe": list(pattern.cwes)},
        "pattern-sources": [{"pattern": s} for s in sources],
        "pattern-sinks": [{"pattern": s} for s in sinks],
    }
    if sanitisers:
        rule["pattern-sanitizers"] = [{"pattern": s} for s in sanitisers]
    text = yaml.safe_dump({"rules": [rule]}, sort_keys=False, allow_unicode=True)
    detector = Detector(
        id=f"semgrep-{pattern.id}"[:64],
        pattern_id=pattern.id,
        kind="semgrep",
        implements=f"taint rule from the pattern's model; invariant: {pattern.invariant}",
        rule_ref=rule_ref,
    )
    return CompiledDetector(detector, text)
