"""LLM provider interface, a fake for tests, and the manual provider.

There is deliberately **no** HTTP provider here. Adding a paid API or a local runtime needs the
researcher's explicit approval (PROJECT_PLAN, Phase 7).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Generic, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from vulnscope.analysis.ai.prompts import Rendered
from vulnscope.core.actors import is_automated_actor
from vulnscope.core.errors import HumanApprovalRequired, VulnScopeError

T = TypeVar("T", bound=BaseModel)
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,100}$")


class AwaitingHumanResponse(VulnScopeError):
    """The prompt was written to a file; a human must run it and save the response."""


class ResponseInvalid(VulnScopeError):
    """A response file did not match the schema (including adversarial or malformed output)."""


@dataclass(frozen=True)
class Provenance:
    prompt_id: str
    prompt_version: str
    prompt_digest: str
    model: str  # as reported by whoever ran it
    answered_on: date
    human: str


@dataclass(frozen=True)
class AdvisoryOutput(Generic[T]):
    """AI output plus where it came from. Advisory data only: it has no way to act on anything."""

    result: T
    provenance: Provenance


class LLMProvider(Protocol):
    def complete(self, prompt: Rendered, schema: type[T], *, key: str) -> AdvisoryOutput[T]: ...


def require_opt_in(prompt: Rendered, target: str, opted_in: frozenset[str]) -> None:
    """Prompts built from unpublished findings leave the machine only with per-target opt-in."""
    if prompt.contains_unpublished and target not in opted_in:
        raise HumanApprovalRequired(
            f"no opt-in recorded for sending unpublished data about {target}"
        )


class FakeProvider:
    """Deterministic provider for tests: replies come from a mapping keyed by ``key``."""

    def __init__(
        self, replies: Mapping[str, Mapping[str, object]], model: str = "fake-model"
    ) -> None:
        self._replies, self._model = replies, model
        self.prompts: list[Rendered] = []

    def complete(self, prompt: Rendered, schema: type[T], *, key: str) -> AdvisoryOutput[T]:
        self.prompts.append(prompt)
        try:
            result = schema.model_validate(self._replies[key])
        except ValidationError as exc:
            raise ResponseInvalid(f"fake reply for {key!r} does not match the schema") from exc
        prov = Provenance(prompt.template_id, prompt.version, prompt.digest, self._model,
                          date(2000, 1, 1), "fake-human")  # fmt: skip
        return AdvisoryOutput(result, prov)


class ManualProvider:
    """Prompt file out, human-run, response file in. No network, no API."""

    def __init__(self, workspace: Path, *, today: Callable[[], date] = date.today) -> None:
        self._prompts = workspace / "prompts"
        self._responses = workspace / "responses"
        self._today = today

    def complete(self, prompt: Rendered, schema: type[T], *, key: str) -> AdvisoryOutput[T]:
        if not _SAFE_ID.match(key):
            raise ValueError("key must be a plain identifier")
        prompt_path = self._prompts / f"{key}.md"
        response_path = self._responses / f"{key}.json"
        if not response_path.exists():
            self._prompts.mkdir(parents=True, exist_ok=True)
            self._responses.mkdir(parents=True, exist_ok=True)
            prompt_path.write_text(prompt.text, encoding="utf-8")
            raise AwaitingHumanResponse(
                f"prompt written to {prompt_path}; run it in your assistant and save the JSON "
                f"envelope to {response_path}"
            )
        return self._read(response_path, prompt, schema)

    def _read(self, path: Path, prompt: Rendered, schema: type[T]) -> AdvisoryOutput[T]:
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
            meta = envelope["provenance"]
            human = str(meta["human"]).strip()
            model = str(meta["model"]).strip()
            answered = date.fromisoformat(str(meta["date"]))
            if set(envelope) != {"provenance", "output"} or set(meta) != {"model", "date", "human"}:
                raise ValueError("unexpected keys in the response envelope")
            if not human or not model:
                raise ValueError("human and model must be filled in")
            result = schema.model_validate(envelope["output"])
        except (OSError, ValueError, KeyError, TypeError, ValidationError) as exc:
            raise ResponseInvalid(
                f"{path.name}: response does not validate ({type(exc).__name__})"
            ) from exc
        if is_automated_actor(human):
            raise HumanApprovalRequired(
                f"the responder {human!r} must be a person, not an automated actor"
            )
        prov = Provenance(prompt.template_id, prompt.version, prompt.digest, model, answered, human)
        return AdvisoryOutput(result, prov)
