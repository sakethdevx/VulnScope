"""Heuristics about who an actor is. Shared by every module that records a human decision."""

import re

_AUTOMATED_MARKERS = re.compile(
    r"\b(ai|bot|system|claude|assistant|gpt|llm|automated|script)\b", re.IGNORECASE
)


def is_automated_actor(name: str) -> bool:
    """True if ``name`` looks like an AI, bot or script rather than a person."""
    return bool(_AUTOMATED_MARKERS.search(name))
