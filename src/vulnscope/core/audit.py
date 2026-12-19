"""Append-only structured audit log (JSON lines).

Every ScopeGuard decision and every finding state change is recorded here. The file is only ever
opened in append mode and written with one ``write`` per event. There is no update or delete API.
This is tamper-*evident* only by convention; it is a local research log, not a security boundary
against a hostile local user.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditEvent:
    actor: str
    action: str
    target: str
    decision: str  # "allow" | "deny" | "transition" | ...
    reason: str
    at: str  # ISO-8601, UTC
    detail: dict[str, Any] | None = None


class AuditLog:
    """Append events to ``path`` (created with parents on first write)."""

    def __init__(self, path: Path, clock: Callable[[], datetime] | None = None) -> None:
        self._path = path
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def record(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        decision: str,
        reason: str,
        detail: dict[str, Any] | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            actor,
            action,
            target,
            decision,
            reason,
            self._clock().astimezone(UTC).isoformat(),
            detail,
        )
        line = json.dumps(asdict(event), sort_keys=True, ensure_ascii=False) + "\n"
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line)
        return event

    def read_all(self) -> list[AuditEvent]:
        if not self._path.exists():
            return []
        with self._path.open(encoding="utf-8") as handle:
            return [AuditEvent(**json.loads(line)) for line in handle if line.strip()]
