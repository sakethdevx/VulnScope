"""Exhaustive ScopeGuard table tests. The guard must default to deny."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from test_core_manifest import blackbox, whitebox
from vulnscope.core.audit import AuditLog
from vulnscope.core.errors import AuthorisationExpired, ScopeViolation
from vulnscope.core.guard import Action, ActionKind, Decision, ScopeGuard, Target
from vulnscope.core.manifest import ScopeManifest, parse_manifest

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
REPO = "https://github.com/example/lib-a"


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def make_guard(
    tmp_path: Path, *manifests: ScopeManifest, clock: Clock | None = None, max_age: int = 180
) -> ScopeGuard:
    return ScopeGuard(
        manifests,
        AuditLog(tmp_path / "audit.jsonl"),
        max_policy_age_days=max_age,
        clock=clock or Clock(),
    )


def wb(**kw: object) -> ScopeManifest:
    return parse_manifest(whitebox(**kw))


def bb(**kw: object) -> ScopeManifest:
    return parse_manifest(blackbox(**kw))


def web(url: str) -> Target:
    return Target(url=url)


def repo(url: str = REPO) -> Target:
    return Target(repository=url)


READ = Action(ActionKind.READ)
CLONE = Action(ActionKind.CLONE)
ANALYSE = Action(ActionKind.ANALYSE)
REQUEST = Action(ActionKind.NETWORK_REQUEST)
ACTIVE = Action(ActionKind.ACTIVE_TEST)


def test_no_manifests_denies_everything(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    for target in (repo(), web("https://app.example.org/")):
        decision = guard.check(target, READ)
        assert not decision
        assert "default deny" in decision.reason


@pytest.mark.parametrize("action", [READ, CLONE, ANALYSE])
def test_whitebox_repository_actions_allowed(tmp_path: Path, action: Action) -> None:
    decision = make_guard(tmp_path, wb()).check(repo(), action)
    assert decision.allowed
    assert decision.manifest_id == "lib-a"


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/example/lib-a.git",
        "HTTPS://GITHUB.COM/example/lib-a/",
        "https://github.com:443/example/lib-a",
    ],
)
def test_repository_spellings_are_normalised(tmp_path: Path, url: str) -> None:
    assert make_guard(tmp_path, wb()).check(repo(url), CLONE)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/example/lib-b",
        "https://github.com/example/lib-a-extra",
        "https://github.com/example/lib-a/sub",
        "https://github.com/Example/lib-a",
        "https://gitlab.com/example/lib-a",
        "http://github.com/example/lib-a",
        "https://github.com/example",
        "not a url",
    ],
)
def test_wrong_repository_denied(tmp_path: Path, url: str) -> None:
    assert not make_guard(tmp_path, wb()).check(repo(url), CLONE)


def test_repository_action_kinds_only(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, wb())
    assert not guard.check(repo(), REQUEST)
    assert not guard.check(repo(), ACTIVE)


def test_whitebox_manifest_never_allows_network_targets(tmp_path: Path) -> None:
    assert not make_guard(tmp_path, wb()).check(web("https://github.com/example/lib-a"), REQUEST)


def test_blackbox_request_allowed_and_normalised(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, bb(), clock=Clock())
    assert guard.check(web("https://app.example.org/x"), REQUEST)
    assert guard.check(web("HTTPS://App.Example.org.:443/a/../x"), REQUEST)


@pytest.mark.parametrize(
    "url",
    [
        "https://other.example.org/",
        "https://app.example.org.evil.com/",
        "https://evil.com/?h=app.example.org",
        "https://app.example.org:8443/",
        "https://sub.app.example.org/",
        "https://example.org/",
        "ftp://app.example.org/",
        "https://user:pw@app.example.org/",
        "https://app.example.org/..%2f..%2fx",
    ],
)
def test_blackbox_wrong_or_tricky_hosts_denied(tmp_path: Path, url: str) -> None:
    assert not make_guard(tmp_path, bb()).check(web(url), REQUEST)


def test_blackbox_repository_target_denied(tmp_path: Path) -> None:
    assert not make_guard(tmp_path, bb()).check(repo(), CLONE)


def test_blackbox_non_network_action_denied(tmp_path: Path) -> None:
    assert not make_guard(tmp_path, bb()).check(web("https://app.example.org/"), CLONE)


def test_blackbox_explicit_port(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, bb(scope={"hosts": ["app.example.org:8443"]}))
    assert guard.check(web("https://app.example.org:8443/"), REQUEST)
    assert not guard.check(web("https://app.example.org/"), REQUEST)


def test_path_allow_and_deny_lists(tmp_path: Path) -> None:
    manifest = bb(
        scope={
            "hosts": ["app.example.org"],
            "paths_allowed": ["/api"],
            "paths_denied": ["/api/admin"],
        }
    )
    guard = make_guard(tmp_path, manifest, clock=Clock())
    ok = [
        ("https://app.example.org/api", True),
        ("https://app.example.org/api/users", True),
        ("https://app.example.org/api/admin", False),
        ("https://app.example.org/api/admin/x", False),
        ("https://app.example.org/api/../admin", False),
        ("https://app.example.org/api/./admin", False),
        ("https://app.example.org/apiary", False),
        ("https://app.example.org/", False),
    ]
    for url, expected in ok:
        guard._requests.clear()  # keep the rate limit out of this table
        assert bool(guard.check(web(url), REQUEST)) is expected, url


def test_denied_path_wins_without_an_allow_list(tmp_path: Path) -> None:
    manifest = bb(scope={"hosts": ["app.example.org"], "paths_denied": ["/private"]})
    guard = make_guard(tmp_path, manifest)
    assert guard.check(web("https://app.example.org/public"), REQUEST)
    assert not guard.check(web("https://app.example.org/private/x"), REQUEST)


def test_zero_request_rate_means_no_network(tmp_path: Path) -> None:
    manifest = bb(limits={"max_requests_per_second": 0, "active_testing_allowed": False})
    decision = make_guard(tmp_path, manifest).check(web("https://app.example.org/"), REQUEST)
    assert not decision
    assert "no network requests" in decision.reason


def test_rate_limit_sliding_window(tmp_path: Path) -> None:
    clock = Clock()
    manifest = bb(limits={"max_requests_per_second": 2, "active_testing_allowed": False})
    guard = make_guard(tmp_path, manifest, clock=clock)
    url = web("https://app.example.org/")
    assert guard.check(url, REQUEST)
    assert guard.check(url, REQUEST)
    third = guard.check(url, REQUEST)
    assert not third
    assert "rate limit" in third.reason
    clock.now += timedelta(seconds=1)
    assert guard.check(url, REQUEST)


def test_active_testing_needs_explicit_permission(tmp_path: Path) -> None:
    url = web("https://app.example.org/")
    assert not make_guard(tmp_path, bb()).check(url, ACTIVE)
    allowed = bb(limits={"max_requests_per_second": 1, "active_testing_allowed": True})
    assert make_guard(tmp_path, allowed).check(url, ACTIVE)


@pytest.mark.parametrize("name", ["denial-of-service", "Social-Engineering", " data-exfiltration "])
def test_baseline_forbidden_actions_always_denied(tmp_path: Path, name: str) -> None:
    decision = make_guard(tmp_path, wb()).check(repo(), Action(ActionKind.ANALYSE, name))
    assert not decision
    assert "forbidden" in decision.reason


def test_manifest_forbidden_actions_extend_the_baseline(tmp_path: Path) -> None:
    manifest = wb(scope={"repositories": [REPO], "forbidden_actions": ["fuzzing"]})
    guard = make_guard(tmp_path, manifest)
    assert not guard.check(repo(), Action(ActionKind.ANALYSE, "fuzzing"))
    assert guard.check(repo(), Action(ActionKind.ANALYSE, "semgrep"))


def test_forbidding_an_action_kind_denies_it(tmp_path: Path) -> None:
    manifest = wb(scope={"repositories": [REPO], "forbidden_actions": ["clone"]})
    assert not make_guard(tmp_path, manifest).check(repo(), CLONE)


@pytest.mark.parametrize(
    ("today", "allowed"),
    [
        (date(2026, 11, 30), False),  # before recorded_on (2026-12-01)
        (date(2026, 12, 1), True),
        (date(2027, 3, 1), True),  # expires_on is the last valid day
        (date(2027, 3, 2), False),
    ],
)
def test_authorisation_window(tmp_path: Path, today: date, allowed: bool) -> None:
    clock = Clock(datetime.combine(today, datetime.min.time(), tzinfo=UTC))
    assert bool(make_guard(tmp_path, wb(), clock=clock).check(repo(), READ)) is allowed


def test_expired_manifest_raises_authorisation_expired(tmp_path: Path) -> None:
    clock = Clock(datetime(2027, 6, 1, tzinfo=UTC))
    with pytest.raises(AuthorisationExpired):
        make_guard(tmp_path, wb(), clock=clock).require(repo(), READ)


def test_policy_age_applies_to_policy_bases_only(tmp_path: Path) -> None:
    verified = date(2026, 12, 1)
    bounty = bb(
        authorisation__policy_verified_on=verified, authorisation__expires_on=date(2028, 1, 1)
    )
    url = web("https://app.example.org/")
    on_limit = Clock(
        datetime.combine(verified + timedelta(days=180), datetime.min.time(), tzinfo=UTC)
    )
    over = Clock(datetime.combine(verified + timedelta(days=181), datetime.min.time(), tzinfo=UTC))
    assert make_guard(tmp_path, bounty, clock=on_limit).check(url, REQUEST)
    stale = make_guard(tmp_path, bounty, clock=over).check(url, REQUEST)
    assert not stale
    assert "too old" in stale.reason
    # a shorter configured maximum is honoured
    assert not make_guard(tmp_path, bounty, clock=on_limit, max_age=90).check(url, REQUEST)
    # public-open-source has no policy-age rule
    old_public = wb(authorisation__expires_on=date(2030, 1, 1))
    far = Clock(datetime(2029, 1, 1, tzinfo=UTC))
    assert make_guard(tmp_path, old_public, clock=far).check(repo(), READ)


def test_future_policy_verification_denied(tmp_path: Path) -> None:
    manifest = bb(authorisation__policy_verified_on=date(2027, 1, 1))
    assert not make_guard(tmp_path, manifest).check(web("https://app.example.org/"), REQUEST)


def test_stale_policy_raises_authorisation_expired(tmp_path: Path) -> None:
    manifest = bb(authorisation__policy_verified_on=date(2026, 1, 1))
    with pytest.raises(AuthorisationExpired):
        make_guard(tmp_path, manifest).require(web("https://app.example.org/"), REQUEST)


def test_require_raises_scope_violation_for_out_of_scope(tmp_path: Path) -> None:
    with pytest.raises(ScopeViolation) as caught:
        make_guard(tmp_path, wb()).require(repo("https://github.com/other/x"), READ)
    assert not isinstance(caught.value, AuthorisationExpired)


def test_second_manifest_can_authorise_when_first_does_not(tmp_path: Path) -> None:
    other = wb(
        target__id="lib-b",
        scope={"repositories": ["https://github.com/example/lib-b"]},
    )
    guard = make_guard(tmp_path, wb(), other)
    assert guard.check(repo("https://github.com/example/lib-b"), READ).manifest_id == "lib-b"


def test_expired_manifest_is_not_rescued_by_another_that_lacks_the_target(tmp_path: Path) -> None:
    expired = wb(
        authorisation__recorded_on=date(2026, 1, 1), authorisation__expires_on=date(2026, 2, 1)
    )
    other = wb(target__id="lib-b", scope={"repositories": ["https://github.com/example/lib-b"]})
    decision = make_guard(tmp_path, expired, other).check(repo(), READ)
    assert not decision
    assert "expired" in decision.reason


def test_target_requires_exactly_one_field() -> None:
    with pytest.raises(ValueError, match="exactly one"):
        Target()
    with pytest.raises(ValueError, match="exactly one"):
        Target(repository=REPO, url="https://example.org/")


def test_decision_truthiness_defaults_to_deny() -> None:
    assert not Decision(False, "x")
    assert Decision(True, "x")


def test_every_decision_is_audited_allow_and_deny(tmp_path: Path) -> None:
    guard = make_guard(tmp_path, wb())
    guard.check(repo(), READ)
    guard.check(repo("https://github.com/other/x"), READ)
    guard.check(repo("garbage"), READ)
    events = AuditLog(tmp_path / "audit.jsonl").read_all()
    assert [e.decision for e in events] == ["allow", "deny", "deny"]
    assert events[0].actor == "scopeguard"
    assert events[0].target == REPO
    assert "unusable target" in events[2].reason


def test_guard_does_not_read_scores_or_organisations() -> None:
    import vulnscope.core.guard as guard_module

    source = Path(guard_module.__file__).read_text(encoding="utf-8")
    assert "organisations" not in source.replace("organisation_id", "")
