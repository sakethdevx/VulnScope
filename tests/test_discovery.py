"""Discovery: only curated patterns compile, targets come only from guarded manifests, and the
scanner is injected. The scanner here is a stand-in that proves the wiring; real Semgrep matching
is covered by the optional integration test, which is skipped when Semgrep is not installed."""

from __future__ import annotations

import ast
import shutil
from datetime import date
from pathlib import Path

import pytest
import yaml

import vulnscope.discovery as discovery_pkg
from test_core_guard import Clock, make_guard
from test_core_manifest import blackbox, whitebox
from test_patterns import ON, make
from vulnscope.core.audit import AuditLog
from vulnscope.core.errors import ScopeViolation
from vulnscope.core.manifest import parse_manifest
from vulnscope.discovery.candidates import ScanHit, discover, rank_hits
from vulnscope.discovery.compile import CannotCompile, compile_semgrep
from vulnscope.discovery.select import select_targets
from vulnscope.patterns.models import transition

REPO = "https://github.com/example/lib-a"


def curated(**kw):
    return transition(make(**kw), "curated", by="A. Researcher", on=ON)


# ------------------------------------------------------------------ compilation


def test_a_curated_pattern_compiles_to_a_taint_rule() -> None:
    pattern = curated()
    compiled = compile_semgrep(pattern, languages=["python"], rule_ref="rules/p.yml")
    rule = yaml.safe_load(compiled.rule_text)["rules"][0]
    assert rule["id"] == "vulnscope.path-traversal-join"
    assert rule["mode"] == "taint"
    assert rule["languages"] == ["python"]
    assert {"pattern": "request parameter"} in rule["pattern-sources"]
    assert {"pattern": "request.args"} in rule["pattern-sources"]  # framework variation
    assert {"pattern": "send_file"} in rule["pattern-sinks"]
    assert {"pattern": "safe_join"} in rule["pattern-sanitizers"]
    assert rule["metadata"] == {"vulnscope_pattern": pattern.id, "cwe": ["CWE-22"]}
    assert pattern.invariant in rule["message"]
    assert compiled.detector.pattern_id == pattern.id
    assert compiled.detector.kind == "semgrep"
    assert len(compiled.rule_hash) == 64


def test_compilation_is_deterministic_and_variations_are_optional() -> None:
    pattern = curated()
    a = compile_semgrep(pattern, languages=["python", "javascript"], rule_ref="r")
    b = compile_semgrep(pattern, languages=["javascript", "python"], rule_ref="r")
    assert a.rule_hash == b.rule_hash
    plain = yaml.safe_load(
        compile_semgrep(
            pattern, languages=["python"], rule_ref="r", include_variations=False
        ).rule_text
    )["rules"][0]
    assert {"pattern": "request.args"} not in plain["pattern-sources"]


@pytest.mark.parametrize("status", ["draft", "rejected"])
def test_only_curated_patterns_compile(status: str) -> None:
    pattern = make()
    if status == "rejected":
        pattern = transition(pattern, "rejected", by="A. Researcher", on=ON)
    with pytest.raises(CannotCompile, match="only curated"):
        compile_semgrep(pattern, languages=["python"], rule_ref="r")


def test_non_dataflow_and_empty_models_do_not_compile() -> None:
    state = curated(model={"framing": "state", "note": "needs a hand-written detector"})
    with pytest.raises(CannotCompile, match="state framing"):
        compile_semgrep(state, languages=["python"], rule_ref="r")
    no_sinks = curated(model={"framing": "dataflow", "sources": ["a"], "sinks": []}, variations=[])
    with pytest.raises(CannotCompile, match="no source/sink"):
        compile_semgrep(no_sinks, languages=["python"], rule_ref="r")
    with pytest.raises(CannotCompile, match="language"):
        compile_semgrep(curated(), languages=[], rule_ref="r")


# ------------------------------------------------------------------ target selection


def test_targets_come_only_from_guarded_whitebox_manifests(tmp_path: Path) -> None:
    ok = parse_manifest(
        whitebox(scope={"repositories": [REPO, "https://github.com/example/lib-b"]})
    )
    other = parse_manifest(
        whitebox(target__id="lib-c", scope={"repositories": ["https://github.com/example/lib-c"]})
    )
    black = parse_manifest(blackbox())
    guard = make_guard(tmp_path, ok, other, black, clock=Clock())
    selected = select_targets([black, other, ok], guard)
    assert [(s.repository, s.manifest_id) for s in selected] == [
        (REPO, "lib-a"),
        ("https://github.com/example/lib-b", "lib-a"),
        ("https://github.com/example/lib-c", "lib-c"),
    ]


def test_expired_manifests_select_nothing_and_the_denial_is_audited(tmp_path: Path) -> None:
    expired = parse_manifest(whitebox(authorisation__expires_on=date(2026, 12, 10)))
    guard = make_guard(tmp_path, expired, clock=Clock())
    assert select_targets([expired], guard) == []
    assert [e.decision for e in AuditLog(tmp_path / "audit.jsonl").read_all()] == ["deny"]


def test_a_manifest_the_guard_does_not_hold_selects_nothing(tmp_path: Path) -> None:
    held = parse_manifest(whitebox())
    stranger = parse_manifest(
        whitebox(target__id="stranger", scope={"repositories": ["https://github.com/x/y"]})
    )
    guard = make_guard(tmp_path, held, clock=Clock())
    assert select_targets([stranger], guard) == []


# ------------------------------------------------------------------ candidates


def scanner_returning(*hits: ScanHit):
    calls = []

    def scan(repository: str, directory: Path, rule_file: Path):
        calls.append((repository, directory, rule_file))
        assert rule_file.read_text().startswith("rules:")
        return list(hits)

    scan.calls = calls
    return scan


def test_discovery_produces_ranked_candidates_in_the_candidate_state(tmp_path: Path) -> None:
    pattern = curated(provenance={**make().provenance.model_dump(), "confidence": "high"})
    compiled = compile_semgrep(pattern, languages=["python"], rule_ref="r")
    guard = make_guard(tmp_path, parse_manifest(whitebox()), clock=Clock())
    scan = scanner_returning(
        ScanHit("b.py", 9, "r", "m"), ScanHit("a.py", 3, "r", "m"), ScanHit("a.py", 7, "r", "m")
    )
    found = discover(pattern, compiled, REPO, tmp_path, tmp_path / "rules" / "p.yml",
                     guard=guard, audit=AuditLog(tmp_path / "audit.jsonl"), scan=scan)  # fmt: skip
    assert [(c.file, c.line) for c in found] == [("a.py", 3), ("a.py", 7), ("b.py", 9)]
    assert [c.score for c in found] == [32, 32, 31]
    assert all(c.finding.state.value == "candidate" for c in found)
    assert all(c.pattern_id == pattern.id and c.repository == REPO for c in found)
    assert any(w.startswith("unchecked precondition") for w in found[0].why)
    assert len({c.finding.id for c in found}) == 3


def test_discovery_refuses_an_unauthorised_repository_and_never_scans(tmp_path: Path) -> None:
    pattern = curated()
    compiled = compile_semgrep(pattern, languages=["python"], rule_ref="r")
    guard = make_guard(tmp_path, parse_manifest(whitebox()), clock=Clock())
    scan = scanner_returning(ScanHit("a.py", 1, "r", "m"))
    with pytest.raises(ScopeViolation):
        discover(pattern, compiled, "https://github.com/someone/else", tmp_path, tmp_path / "p.yml",
                 guard=guard, audit=AuditLog(tmp_path / "a.jsonl"), scan=scan)  # fmt: skip
    assert scan.calls == []
    assert not (tmp_path / "p.yml").exists()


def test_ranking_prefers_confidence_and_clustered_hits() -> None:
    low = make()
    ranked = rank_hits(low, [ScanHit("x.py", 1, "r", "m")])
    assert ranked[0][1] == 2 * 10 + 1  # medium confidence, one hit
    assert rank_hits(low, []) == []


def test_candidates_are_never_verified_by_discovery(tmp_path: Path) -> None:
    pattern = curated()
    compiled = compile_semgrep(pattern, languages=["python"], rule_ref="r")
    guard = make_guard(tmp_path, parse_manifest(whitebox()), clock=Clock())
    found = discover(pattern, compiled, REPO, tmp_path, tmp_path / "p.yml", guard=guard,
                     audit=AuditLog(tmp_path / "a.jsonl"), scan=scanner_returning(ScanHit("a.py", 1, "r", "m")))  # fmt: skip
    assert found[0].finding.verdict is None
    assert found[0].finding.evidence == []


# ------------------------------------------------------------------ boundaries


def test_discovery_cannot_reach_organisations_or_analysis() -> None:
    banned = ("vulnscope.organisations", "vulnscope.analysis", "vulnscope.evaluation")
    for path in Path(discovery_pkg.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            assert not [n for n in names if n.startswith(banned)], (path.name, names)


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")
def test_semgrep_matches_a_seeded_vulnerable_fixture_and_not_the_fixed_one(tmp_path: Path) -> None:
    """Needs Semgrep and has NOT been run in the development environment that wrote it."""
    import json
    import subprocess

    pattern = curated(
        model={"framing": "dataflow", "sources": ["request.args.get(...)"], "sinks": ["open(...)"],
               "sanitisers": ["safe_join(...)"], "propagators": []},
        variations=[],
    )  # fmt: skip
    rule = tmp_path / "rule.yml"
    rule.write_text(compile_semgrep(pattern, languages=["python"], rule_ref="r").rule_text)
    (tmp_path / "bad.py").write_text(
        "def f(request):\n    name = request.args.get('n')\n    return open(name)\n"
    )
    (tmp_path / "ok.py").write_text("def f(request):\n    name = request.args.get('n')\n    return open(safe_join('/b', name))\n")  # fmt: skip
    out = subprocess.run(["semgrep", "scan", "--json", "--metrics=off", "--config", str(rule), str(tmp_path)],  # noqa: S603, S607
                         capture_output=True, text=True, check=False).stdout  # fmt: skip
    paths = {Path(r["path"]).name for r in json.loads(out)["results"]}
    assert paths == {"bad.py"}
