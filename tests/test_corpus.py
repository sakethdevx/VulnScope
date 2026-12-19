"""Corpus: admission rubric, splits and leakage, guarded clone, diff extraction, audit sampling."""

from __future__ import annotations

import copy
import os
import shutil
import subprocess
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from test_core_guard import Clock, make_guard
from test_core_manifest import whitebox
from vulnscope.core.errors import FetchError, ManifestError, ScopeViolation
from vulnscope.core.manifest import parse_manifest
from vulnscope.core.stats import wilson_interval
from vulnscope.corpus.audit_sample import audit_sample, estimate_label_error
from vulnscope.corpus.gitops import (
    DiffSummary,
    FileChange,
    clone_repository,
    extract_diff,
    focus_problems,
    workspace_path,
)
from vulnscope.corpus.pair import CorpusPair, admission_problems, admitted, load_pair, load_pairs
from vulnscope.corpus.splits import assign_split, leakage_problems, wrong_splits

REPO = "https://github.com/example/lib-a"
ROOT = (
    "The handler joins a user supplied name onto the base directory and opens it without checking "
    "that the resolved path is still inside the base directory, so '..' escapes it."
)  # noqa: E501


def pair_data(**kw) -> dict:
    base = {
        "id": "lib-a-001", "advisory_id": "CVE-2030-0001", "cwe": "CWE-22", "repository": REPO,
        "language": "python", "vulnerable_commit": "a" * 40, "fixed_commit": "b" * 40,
        "split": "dev", "tier": "A", "root_cause": ROOT,
        "label": {"file": "lib/files.py", "start_line": 10, "end_line": 14, "function": "open_named",
                  "provenance": "curator read the fix diff and the advisory"},
        "fix_is_focused": True, "fix_removes_weakness": True, "licence_permits_excerpts": True,
        "curated_by": "A. Researcher", "curated_on": date(2026, 12, 19), "notes": None,
    }  # fmt: skip
    return {**base, **kw}


def pair(**kw) -> CorpusPair:
    return CorpusPair.model_validate(pair_data(**kw))


# ------------------------------------------------------------------ admission rubric


def test_a_complete_pair_is_admitted() -> None:
    assert admission_problems(pair()) == []
    assert admitted(pair(tier="B"))


@pytest.mark.parametrize(
    ("changes", "fragment"),
    [
        ({"tier": "C"}, "tier C"),
        ({"cwe": "79"}, "cwe must look like"),
        ({"cwe": "CWE-"}, "cwe must look like"),
        ({"repository": "http://github.com/example/lib-a"}, "plain https"),
        ({"repository": "git@github.com:example/lib-a.git"}, "plain https"),
        ({"fixed_commit": "a" * 40}, "must differ"),
        ({"root_cause": "buggy"}, "root_cause needs"),
        ({"root_cause": " " * 300}, "root_cause needs"),
        ({"label": None}, "not labelled"),
        ({"label": {**pair_data()["label"], "start_line": 20, "end_line": 5}}, "ends before"),
        ({"fix_is_focused": False}, "not focused"),
        ({"fix_removes_weakness": False}, "removes the weakness"),
        ({"licence_permits_excerpts": False}, "licence"),
        ({"curated_by": "claude"}, "automated actor"),
        ({"curated_by": "ai-bot"}, "automated actor"),
    ],
)
def test_incomplete_pairs_are_rejected(changes: dict, fragment: str) -> None:
    assert any(fragment in p for p in admission_problems(pair(**changes)))


@pytest.mark.parametrize(
    "changes",
    [{"vulnerable_commit": "abc"}, {"fixed_commit": "A" * 40}, {"split": "validation"}, {"tier": "D"},
     {"surprise": 1}, {"id": "Bad Id"}],
)  # fmt: skip
def test_malformed_pairs_fail_validation(changes: dict) -> None:
    with pytest.raises(ValueError, match="validation error"):
        pair(**changes)


def test_loading_pairs(tmp_path: Path) -> None:
    assert load_pairs(tmp_path / "none") == []
    import yaml

    (tmp_path / "a.pair.yaml").write_text(yaml.safe_dump(pair_data(), sort_keys=False))
    assert [p.id for p in load_pairs(tmp_path)] == ["lib-a-001"]
    (tmp_path / "b.pair.yaml").write_text(yaml.safe_dump(pair_data(), sort_keys=False))
    with pytest.raises(ManifestError, match="duplicate pair ids"):
        load_pairs(tmp_path)
    (tmp_path / "c.pair.yaml").write_text("id: x\n")
    (tmp_path / "b.pair.yaml").unlink()
    with pytest.raises(ManifestError, match="invalid corpus pair"):
        load_pair(tmp_path / "c.pair.yaml")


def test_the_repository_ships_no_invented_pairs() -> None:
    assert load_pairs(Path(__file__).resolve().parents[1] / "corpus" / "pairs") == []


# ------------------------------------------------------------------ splits


def test_split_is_deterministic_and_spelling_independent() -> None:
    a = assign_split("https://github.com/example/lib-a")
    assert a == assign_split("HTTPS://GitHub.com/example/lib-a.git/")
    assert a in {"dev", "test"}
    assert a == assign_split(REPO)


def test_split_proportions_and_extremes() -> None:
    repos = [f"https://github.com/o/r{i}" for i in range(1000)]
    test_share = sum(assign_split(r) == "test" for r in repos) / len(repos)
    assert 0.25 < test_share < 0.35  # default 30%
    assert {assign_split(r, test_percent=0) for r in repos} == {"dev"}
    assert {assign_split(r, test_percent=100) for r in repos} == {"test"}
    with pytest.raises(ValueError, match="test_percent"):
        assign_split(REPO, test_percent=101)
    assert assign_split(REPO, salt="other") in {"dev", "test"}


def test_no_repository_can_sit_in_both_splits() -> None:
    both = [pair(id="p1", split="dev"), pair(id="p2", split="test", advisory_id="CVE-2030-0002",
                                             fixed_commit="c" * 40)]  # fmt: skip
    problems = leakage_problems(both)
    assert any("is in both splits" in p and "github.com/example/lib-a" in p for p in problems)
    assert (
        leakage_problems(
            [pair(id="p1"), pair(id="p3", advisory_id="CVE-2030-0003", fixed_commit="d" * 40)]
        )
        == []
    )


def test_same_advisory_and_shared_fix_are_flagged() -> None:
    first = pair(id="p1", split="dev")
    second = pair(id="p2", repository="https://github.com/example/other", split="test",
                  fixed_commit="c" * 40)  # fmt: skip
    assert any(
        "advisory CVE-2030-0001 is in both splits" in p for p in leakage_problems([first, second])
    )
    dup = pair(id="p4", advisory_id="CVE-2030-0009")
    assert any("fix commit shared" in p for p in leakage_problems([first, dup]))


def test_wrong_splits_are_reported() -> None:
    right = assign_split(REPO)
    wrong = "test" if right == "dev" else "dev"
    assert wrong_splits([pair(split=right)]) == []
    assert "assigns" in wrong_splits([pair(split=wrong)])[0]


# ------------------------------------------------------------------ guarded clone


def authorised_guard(tmp_path: Path):
    return make_guard(
        tmp_path, parse_manifest(whitebox(scope={"repositories": [REPO]})), clock=Clock()
    )


class FakeRun:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def __call__(self, args, cwd):
        self.calls.append((list(args), cwd))
        return ""


def test_clone_runs_only_with_a_guard_allow(tmp_path: Path) -> None:
    run = FakeRun()
    guard = authorised_guard(tmp_path)
    dest = clone_repository(REPO, tmp_path / "ws", guard, run=run)
    assert dest.parent == (tmp_path / "ws").resolve()
    args, cwd = run.calls[0]
    assert args[:4] == ["clone", "--no-checkout", "--filter=blob:none", "--no-recurse-submodules"]
    assert args[4] == "--"  # the URL can never be read as an option
    assert args[5] == REPO
    assert cwd is None


def test_clone_refuses_unauthorised_repositories_without_running_git(tmp_path: Path) -> None:
    run = FakeRun()
    guard = authorised_guard(tmp_path)
    for url in ("https://github.com/other/thing", "https://github.com/example/lib-a-extra"):
        with pytest.raises(ScopeViolation):
            clone_repository(url, tmp_path / "ws", guard, run=run)
    empty = make_guard(tmp_path)
    with pytest.raises(ScopeViolation):
        clone_repository(REPO, tmp_path / "ws", empty, run=run)
    assert run.calls == []
    assert not (tmp_path / "ws").exists()


def test_clone_is_audited_and_skips_existing(tmp_path: Path) -> None:
    run = FakeRun()
    guard = authorised_guard(tmp_path)
    dest = clone_repository(REPO, tmp_path / "ws", guard, run=run)
    dest.mkdir(parents=True)
    clone_repository(REPO, tmp_path / "ws", guard, run=run)
    assert len(run.calls) == 1
    from vulnscope.core.audit import AuditLog

    events = AuditLog(tmp_path / "audit.jsonl").read_all()
    assert [e.decision for e in events] == ["allow", "allow"]
    assert events[0].action == "clone"


def test_workspace_path_stays_inside_the_workspace(tmp_path: Path) -> None:
    path = workspace_path(tmp_path, "https://github.com/Example/Lib-A.git")
    assert path.parent == tmp_path.resolve()
    assert path.name == "github.com__example__lib-a"
    with pytest.raises(ScopeViolation):
        workspace_path(tmp_path, "https://github.com/a/../../etc")


# ------------------------------------------------------------------ diff extraction on real git repos

GIT = shutil.which("git")


def git(repo: Path, *args: str) -> str:
    env = {
        **os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
    }  # fmt: skip
    done = subprocess.run(  # noqa: S603
        [GIT, *args], cwd=repo, env=env, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


@pytest.fixture
def fixture_repo(tmp_path: Path) -> dict:
    repo = tmp_path / "fixture"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "lib").mkdir()
    (repo / "lib" / "files.py").write_text(
        "def open_named(base, name):\n    return open(base + '/' + name)\n"
    )
    (repo / "requirements.txt").write_text("dep==1.0\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "initial")
    vulnerable = git(repo, "rev-parse", "HEAD")
    (repo / "lib" / "files.py").write_text(
        "import os\n\n\ndef open_named(base, name):\n    path = os.path.realpath(os.path.join(base, name))\n"
        "    if not path.startswith(os.path.realpath(base) + os.sep):\n        raise ValueError(name)\n"
        "    return open(path)\n"
    )
    git(repo, "commit", "-q", "-am", "fix traversal")
    fixed = git(repo, "rev-parse", "HEAD")
    (repo / "requirements.txt").write_text("dep==2.0\n")
    git(repo, "commit", "-q", "-am", "bump dep")
    bump = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "side", vulnerable)
    (repo / "side.txt").write_text("x\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "side")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "side")
    merge = git(repo, "rev-parse", "HEAD")
    return {"repo": repo, "vulnerable": vulnerable, "fixed": fixed, "bump": bump, "merge": merge}


def test_diff_of_a_focused_fix(fixture_repo: dict) -> None:
    summary = extract_diff(fixture_repo["repo"], fixture_repo["fixed"])
    assert summary.parent_commit == fixture_repo["vulnerable"]
    assert [f.path for f in summary.files] == ["lib/files.py"]
    assert summary.files[0].added > 0 and summary.files[0].removed == 1
    assert summary.files[0].hunks[0][0] == 1  # pre-fix line numbers, for labelling
    assert focus_problems(summary) == []


def test_dependency_bump_is_flagged(fixture_repo: dict) -> None:
    summary = extract_diff(fixture_repo["repo"], fixture_repo["bump"])
    assert any("dependency" in p for p in focus_problems(summary))


def test_merge_commits_and_unknown_commits_are_refused(fixture_repo: dict) -> None:
    with pytest.raises(FetchError, match="merge or a root"):
        extract_diff(fixture_repo["repo"], fixture_repo["merge"])
    root = git(fixture_repo["repo"], "rev-list", "--max-parents=0", "HEAD")
    with pytest.raises(FetchError, match="merge or a root"):
        extract_diff(fixture_repo["repo"], root)
    with pytest.raises(FetchError):
        extract_diff(fixture_repo["repo"], "f" * 40)
    with pytest.raises(ValueError, match="40-hex"):
        extract_diff(fixture_repo["repo"], "HEAD")
    with pytest.raises(ValueError, match="40-hex"):
        extract_diff(fixture_repo["repo"], "--output=/tmp/x")


def test_focus_heuristics() -> None:
    def summary(*files: FileChange) -> DiffSummary:
        return DiffSummary("p" * 40, "f" * 40, files)

    big = FileChange("src/a.py", 300, 200, False, ((1, 10),))
    assert any("lines" in p for p in focus_problems(summary(big)))
    many = [FileChange(f"src/f{i}.py", 1, 1, False, ((1, 1),)) for i in range(9)]
    assert any("files" in p for p in focus_problems(summary(*many)))
    tests_only = summary(FileChange("tests/test_x.py", 3, 0, False, ((1, 1),)))
    assert any("only tests" in p for p in focus_problems(tests_only))
    docs_only = summary(FileChange("README.md", 3, 0, False, ((1, 1),)))
    assert any("only tests or documentation" in p for p in focus_problems(docs_only))
    renames = summary(FileChange("a.py", 0, 0, True, ()))
    assert any("renames" in p for p in focus_problems(renames))
    assert focus_problems(summary()) == ["the commit changes no files"]


# ------------------------------------------------------------------ audit sample and statistics


def test_audit_sample_is_deterministic_proportional_and_stable() -> None:
    pairs = [pair(id=f"p{i:03d}", advisory_id=f"CVE-2030-{i:04d}") for i in range(50)]
    sample = audit_sample(pairs)
    assert len(sample) == 10  # 20% of 50
    assert sample == audit_sample(list(reversed(pairs)))
    assert audit_sample(pairs[:3]) != []
    assert len(audit_sample(pairs[:1])) == 1
    assert audit_sample([]) == []
    assert len(audit_sample(pairs, fraction_percent=100)) == 50
    for bad in (0, 101, -5):
        with pytest.raises(ValueError, match="fraction_percent"):
            audit_sample(pairs, fraction_percent=bad)


def test_label_error_estimate_and_wilson_interval() -> None:
    estimate = estimate_label_error(10, 1)
    assert estimate.rate == 0.1
    assert 0 < estimate.low < 0.1 < estimate.high < 0.5
    assert estimate_label_error(0, 0).rate is None
    assert (estimate_label_error(0, 0).low, estimate_label_error(0, 0).high) == (0.0, 1.0)
    low, high = wilson_interval(0, 20)
    assert low == 0.0 and 0.1 < high < 0.2
    low, high = wilson_interval(20, 20)
    assert high == 1.0 and 0.8 < low < 0.9
    # a published reference value: 8 successes of 10, 95% Wilson interval ~ (0.490, 0.943)
    low, high = wilson_interval(8, 10)
    assert round(low, 3) == 0.490 and round(high, 3) == 0.943
    for bad in ((-1, 5), (6, 5)):
        with pytest.raises(ValueError, match="successes"):
            wilson_interval(*bad)


def test_pair_roundtrip_through_a_copy() -> None:
    a = pair()
    assert CorpusPair.model_validate(copy.deepcopy(a.model_dump())) == a
    assert datetime(2026, 12, 19, tzinfo=UTC).date() == a.curated_on
