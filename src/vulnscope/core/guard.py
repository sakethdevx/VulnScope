"""ScopeGuard: default-deny authorisation for every operation that could reach a target.

``check(target, action)`` returns a :class:`Decision`; ``require`` raises instead. Every decision,
allow or deny, is written to the audit log, so the log is a complete record of what was asked.

The guard reads manifests and the clock only. It never reads recognition scores, never loads or
creates manifests by itself, and never widens a scope. Black-box callers must call ``check`` for
every redirect hop and resolved address (Phase 12); this class is one URL at a time.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum

from vulnscope.core.audit import AuditLog
from vulnscope.core.errors import AuthorisationExpired, ScopeViolation
from vulnscope.core.manifest import POLICY_BASES, Mode, ScopeManifest
from vulnscope.core.targets import normalise_repository, normalise_web_target, path_within

DEFAULT_MAX_POLICY_AGE_DAYS = 180


class ActionKind(StrEnum):
    READ = "read"  # read already-local files of an authorised repository
    CLONE = "clone"  # fetch a repository
    ANALYSE = "analyse"  # run static analysis over local code
    NETWORK_REQUEST = "network_request"  # any request to a black-box host
    ACTIVE_TEST = "active_test"  # an intrusive request; stricter than NETWORK_REQUEST


_REPO_ACTIONS = {ActionKind.READ, ActionKind.CLONE, ActionKind.ANALYSE}


@dataclass(frozen=True)
class Action:
    """What is about to be done. ``name`` is a free-form label checked against forbidden actions."""

    kind: ActionKind
    name: str = ""


@dataclass(frozen=True)
class Target:
    """What it is done to: exactly one of a repository URL or a web URL."""

    repository: str | None = None
    url: str | None = None

    def __post_init__(self) -> None:
        if (self.repository is None) == (self.url is None):
            raise ValueError("a Target needs exactly one of repository or url")

    @property
    def label(self) -> str:
        return self.repository or self.url or ""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    manifest_id: str | None = None

    def __bool__(self) -> bool:  # `if guard.check(...)` reads naturally and defaults to deny
        return self.allowed


class ScopeGuard:
    """Holds the loaded manifests; the audit log is a required argument by design."""

    def __init__(
        self,
        manifests: Iterable[ScopeManifest],
        audit: AuditLog,
        *,
        max_policy_age_days: int = DEFAULT_MAX_POLICY_AGE_DAYS,
        clock: Callable[[], datetime] | None = None,
        actor: str = "scopeguard",
    ) -> None:
        self._manifests = tuple(manifests)
        self._audit = audit
        self._max_age = timedelta(days=max_policy_age_days)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._actor = actor
        self._requests: dict[str, deque[datetime]] = {}

    # ------------------------------------------------------------------ public API

    def check(self, target: Target, action: Action) -> Decision:
        """Decide and audit. Never raises for a denial; unexpected input is a denial too."""
        try:
            decision = self._decide(target, action)
        except ScopeViolation as exc:  # un-normalisable target
            decision = Decision(False, f"unusable target: {exc}")
        self._audit.record(
            actor=self._actor,
            action=f"{action.kind.value}:{action.name}" if action.name else action.kind.value,
            target=target.label,
            decision="allow" if decision.allowed else "deny",
            reason=decision.reason,
            detail={"manifest": decision.manifest_id},
        )
        return decision

    def require(self, target: Target, action: Action) -> Decision:
        """Like ``check`` but raises ``ScopeViolation`` (``AuthorisationExpired`` if stale)."""
        decision = self.check(target, action)
        if not decision:
            expired = "expired" in decision.reason or "too old" in decision.reason
            raise (AuthorisationExpired if expired else ScopeViolation)(decision.reason)
        return decision

    # ------------------------------------------------------------------ decision logic

    def _decide(self, target: Target, action: Action) -> Decision:
        if not self._manifests:
            return Decision(False, "no manifests loaded: default deny")
        now = self._clock().astimezone(UTC)
        today = now.date()
        denial: Decision | None = None
        for manifest in self._manifests:
            outcome = self._decide_one(manifest, target, action, now, today)
            if outcome.allowed:
                return outcome
            # Prefer the most informative refusal: one from a manifest that names this target.
            if outcome.manifest_id and (denial is None or not denial.manifest_id):
                denial = outcome
        if denial is not None:
            return denial
        return Decision(False, "target is not in any manifest: default deny")

    def _decide_one(
        self, manifest: ScopeManifest, target: Target, action: Action, now: datetime, today: date
    ) -> Decision:
        mid = manifest.target.id
        in_scope = self._matches(manifest, target)
        if in_scope is None:
            return Decision(False, "target is not in this manifest")

        def deny(reason: str) -> Decision:
            return Decision(False, f"manifest {mid}: {reason}", mid)

        auth = manifest.authorisation
        if today < auth.recorded_on:
            return deny(f"authorisation not yet in force (recorded {auth.recorded_on})")
        if today > auth.expires_on:
            return deny(f"authorisation expired on {auth.expires_on}")
        if auth.basis in POLICY_BASES:
            verified = auth.policy_verified_on
            assert verified is not None  # guaranteed by the manifest model  # noqa: S101
            if verified > today:
                return deny(f"policy_verified_on {verified} is in the future")
            if now.date() - verified > self._max_age:
                return deny(
                    f"policy verification too old ({verified}; limit {self._max_age.days} days)"
                )
        names = {action.kind.value, action.name.strip().lower()} - {""}
        hit = names & manifest.forbidden
        if hit:
            return deny(f"forbidden action: {sorted(hit)[0]}")
        return self._decide_action(manifest, target, action, now, deny)

    def _matches(self, manifest: ScopeManifest, target: Target) -> bool | None:
        """``True`` if the target is named by the manifest; ``None`` if it is not."""
        if target.repository is not None:
            return (
                True if normalise_repository(target.repository) in manifest.repositories else None
            )
        assert target.url is not None  # noqa: S101
        web = normalise_web_target(target.url)
        ok = any(e.matches(web.scheme, web.host, web.port) for e in manifest.host_entries)
        return True if ok else None

    def _decide_action(
        self,
        manifest: ScopeManifest,
        target: Target,
        action: Action,
        now: datetime,
        deny: Callable[[str], Decision],
    ) -> Decision:
        mid = manifest.target.id
        if target.repository is not None:
            if manifest.target.mode is not Mode.WHITEBOX:
                return deny("repository target under a non-whitebox manifest")
            if action.kind not in _REPO_ACTIONS:
                return deny(f"{action.kind.value} is not a repository action")
            return Decision(True, f"allowed by manifest {mid}", mid)

        assert target.url is not None  # noqa: S101
        if manifest.target.mode is not Mode.BLACKBOX:
            return deny("network targets need a blackbox manifest")
        if action.kind not in {ActionKind.NETWORK_REQUEST, ActionKind.ACTIVE_TEST}:
            return deny(f"{action.kind.value} is not a network action")
        limits = manifest.limits
        if action.kind is ActionKind.ACTIVE_TEST and not limits.active_testing_allowed:
            return deny("active testing is not allowed by this manifest")
        if limits.max_requests_per_second <= 0:
            return deny("manifest permits no network requests (max_requests_per_second is 0)")
        web = normalise_web_target(target.url)
        if any(path_within(web.path, p) for p in manifest.denied_prefixes):
            return deny(f"path {web.path} is explicitly denied")
        allowed = manifest.allowed_prefixes
        if allowed and not any(path_within(web.path, p) for p in allowed):
            return deny(f"path {web.path} is outside paths_allowed")
        if not self._within_rate(manifest, now):
            return deny("rate limit exceeded")
        return Decision(True, f"allowed by manifest {mid}", mid)

    def _within_rate(self, manifest: ScopeManifest, now: datetime) -> bool:
        """Sliding one-second window; the request is counted only if it is within the limit."""
        window = self._requests.setdefault(manifest.target.id, deque())
        while window and now - window[0] >= timedelta(seconds=1):
            window.popleft()
        if len(window) + 1 > manifest.limits.max_requests_per_second:
            return False
        window.append(now)
        return True
