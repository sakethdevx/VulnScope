"""Documentation and repository-hygiene consistency checks (Phase 0).

These keep the docs, the organisation schema, its example, the scoring rubric and the
repository configuration from drifting apart. They use only the standard library (no YAML
parser): the Phase 0 documents are simple and line-oriented, and Phase 1b adds real
validation (see docs/schemas/organisation.md).
"""

import re
from datetime import date
from functools import cache
from itertools import product
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT / "docs" / "organisation-research-protocol.md"
SCOPE_EXAMPLE = ROOT / "scopes" / "example.scope.yaml"
SCHEMA_DOC = ROOT / "docs" / "schemas" / "organisation.md"
EXAMPLE_ORG = ROOT / "docs" / "schemas" / "example.organisation.yaml"
RESEARCH_README = ROOT / "research" / "organisations" / "README.md"
RUBRIC = ROOT / "docs" / "recognition-scoring.md"

# Sections whose item fields are intentionally not shown in the example (see the schema doc).
EXEMPT_SECTIONS = {"blockers", "score_snapshot"}
# Derived output, never present in hand-written records.
DERIVED_TOP_LEVEL = {"score_snapshot"}

# YAML 1.1 turns these unquoted scalars into booleans: forbidden as tri-state values.
YAML11_BOOL_WORDS = re.compile(
    r"^\s*(?:-\s+)?[A-Za-z_][A-Za-z0-9_]*:\s*(yes|no|on|off|y|n)\s*(?:#.*)?$",
    re.IGNORECASE,
)
KEY_RE = re.compile(r"^\s*(?:-\s+)?([A-Za-z_][A-Za-z0-9_]*):")
TOP_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):")


def _example_lines() -> list[str]:
    return [
        line
        for line in EXAMPLE_ORG.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    ]


def _template_lines() -> list[str]:
    text = RESEARCH_README.read_text(encoding="utf-8")
    match = re.search(r"```yaml\n(.*?)```", text, re.DOTALL)
    assert match, "research/organisations/README.md must contain the yaml template block"
    return [ln for ln in match.group(1).splitlines() if not ln.lstrip().startswith("#")]


def _schema_headings_and_fields() -> tuple[set[str], set[str]]:
    """Return (section names, documented field names) from the schema doc's Fields chapter."""
    text = SCHEMA_DOC.read_text(encoding="utf-8")
    fields_chapter = text.split("\n## Fields", 1)[1].split("\n## Phase 1b validation", 1)[0]
    sections: set[str] = set()
    fields: set[str] = set()
    current: str | None = None
    for line in fields_chapter.splitlines():
        heading = re.match(r"^### `([a-z0-9_]+)`", line)
        if heading:
            current = heading.group(1)
            sections.add(current)
            continue
        row = re.match(r"^\| `([a-z0-9_]+)` \|", line)
        if row and current not in EXEMPT_SECTIONS:
            fields.add(row.group(1))
    return sections, fields


# --- organisation schema <-> example <-> template -----------------------------------------


@pytest.mark.parametrize(
    "bad_line", ["  requires_nda: no", "coordinated_disclosure: Yes", "  - encrypted: off # x"]
)
def test_bool_word_detector_fires(bad_line: str) -> None:
    assert YAML11_BOOL_WORDS.match(bad_line)


@pytest.mark.parametrize(
    "good_line",
    ["  requires_nda: false", "  safe_harbour: unknown", "  name: No Such Org", "  note: none"],
)
def test_bool_word_detector_allows_valid_values(good_line: str) -> None:
    assert not YAML11_BOOL_WORDS.match(good_line)


def test_example_has_no_yaml11_boolean_words() -> None:
    bad = [ln for ln in _example_lines() if YAML11_BOOL_WORDS.match(ln)]
    assert not bad, f"use true/false/unknown, not yes/no/on/off: {bad}"


def test_template_has_no_yaml11_boolean_words() -> None:
    bad = [ln for ln in _template_lines() if YAML11_BOOL_WORDS.match(ln)]
    assert not bad, f"use true/false/unknown, not yes/no/on/off: {bad}"


def test_example_top_level_keys_match_schema_sections() -> None:
    sections, _ = _schema_headings_and_fields()
    example_top = {m.group(1) for ln in _example_lines() if (m := TOP_KEY_RE.match(ln))}
    assert example_top == sections - DERIVED_TOP_LEVEL


def test_template_top_level_keys_match_schema_sections() -> None:
    sections, _ = _schema_headings_and_fields()
    template_top = {m.group(1) for ln in _template_lines() if (m := TOP_KEY_RE.match(ln))}
    assert template_top == sections - DERIVED_TOP_LEVEL


@pytest.mark.parametrize("lines_fn", [_example_lines, _template_lines])
def test_documented_fields_and_yaml_keys_agree(lines_fn) -> None:  # noqa: ANN001
    sections, fields = _schema_headings_and_fields()
    keys = {m.group(1) for ln in lines_fn() if (m := KEY_RE.match(ln))}
    missing_from_yaml = fields - keys
    undocumented = keys - fields - sections
    assert not missing_from_yaml, (
        f"documented but absent from {lines_fn.__name__}: {missing_from_yaml}"
    )
    assert not undocumented, f"in {lines_fn.__name__} but not documented: {undocumented}"


def test_example_is_an_unverified_draft() -> None:
    lines = [ln.strip() for ln in _example_lines()]
    assert any(ln.startswith("status: draft") for ln in lines)
    assert any(ln.startswith("verified_by: null") for ln in lines)
    assert any(ln.startswith("verified_on: null") for ln in lines)


def test_template_is_an_unverified_draft() -> None:
    lines = [ln.strip() for ln in _template_lines()]
    assert any(ln.startswith("status: draft") for ln in lines)
    assert any(ln.startswith("verified_by: null") for ln in lines)


def test_no_research_record_is_verified_without_a_human() -> None:
    """Records may only be `verified` with a non-null `verified_by` (Phase 1b validates fully)."""
    for path in (ROOT / "research" / "organisations").glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        if re.search(r"^\s*status:\s*verified\b", text, re.MULTILINE):
            assert not re.search(r"^\s*verified_by:\s*(null|~)?\s*$", text, re.MULTILINE), path


# --- scoring rubric -----------------------------------------------------------------------


def test_rubric_dimension_maxima_sum_to_100() -> None:
    totals: dict[str, int] = {}
    for line in RUBRIC.read_text(encoding="utf-8").splitlines():
        row = re.match(r"^\| ([A-D])\d \|.*\| (\d+(?:-\d+)?) \|$", line)
        if row:
            points = int(row.group(2).split("-")[-1])  # ranges like 0-50 count their maximum
            totals[row.group(1)] = totals.get(row.group(1), 0) + points
    assert totals == {"A": 100, "B": 100, "C": 100, "D": 100}


def test_rubric_bounty_criterion_is_minor() -> None:
    text = RUBRIC.read_text(encoding="utf-8")
    row = re.search(r"^\| A6 \|.*\| (\d+) \|$", text, re.MULTILINE)
    assert row, "A6 (bounty) criterion must exist"
    assert int(row.group(1)) <= 5


# --- repository hygiene -------------------------------------------------------------------


def test_gitignore_does_not_ignore_legitimate_source_directories() -> None:
    """Build-artifact patterns must be anchored (e.g. `/build/`), not match at any depth."""
    risky_names = {
        "build",
        "dist",
        "eggs",
        "lib64",
        "parts",
        "sdist",
        "var",
        "wheels",
        "env",
        "out",
    }
    unanchored = []
    for raw in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!", "/")):
            continue
        if line.endswith("/") and "/" not in line[:-1] and line[:-1].lower() in risky_names:
            unanchored.append(line)
    assert not unanchored, f"anchor these with a leading '/': {unanchored}"


def test_security_policy_does_not_invent_a_contact() -> None:
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", text), (
        "no email address until the owner supplies one"
    )
    assert "TO BE PROVIDED" in text


def test_readme_has_no_clone_placeholder() -> None:
    assert "<repo-url>" not in (ROOT / "README.md").read_text(encoding="utf-8")


def test_relative_markdown_links_resolve() -> None:
    link = re.compile(r"\]\(([^)#\s]+)(?:#[^)\s]*)?\)")
    files = [*ROOT.glob("*.md"), *ROOT.glob("docs/**/*.md"), *ROOT.glob("research/**/*.md")]
    assert files
    broken = []
    for md in files:
        for target in link.findall(md.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if not (md.parent / target).resolve().exists():
                broken.append(f"{md.relative_to(ROOT)} -> {target}")
    assert not broken, broken


# --- organisation schema v0.2 and protocol v0.2 ---------------------------------------------

SCHEMA_VERSION = "0.2"
RUBRIC_VERSION = "0.1.1"

# (section, field) -> the closed set of values the schema doc must list for that field.
ENUM_VALUES: dict[tuple[str, str], set[str]] = {
    ("identity", "kind"): {"open-source-project", "company", "foundation", "government", "other"},
    ("policy_sources", "kind"): {
        "security_policy",
        "security_txt",
        "bounty_program",
        "vdp_platform",
        "advisory_feed",
        "hall_of_fame",
        "terms_document",
        "pgp_key",
        "other",
    },
    ("policy_sources", "retrieval_status"): {
        "read_complete",
        "read_partial",
        "unreadable",
        "not_attempted",
    },
    ("disclosure_policy", "public_disclosure_permitted"): {
        "permitted",
        "conditional",
        "restricted",
        "forbidden",
        "unknown",
    },
    ("disclosure_policy", "safe_harbour"): {"explicit", "implied", "absent", "unknown"},
    ("recognition_mechanisms", "type"): {
        "hall_of_fame",
        "advisory_credit",
        "cve_credit",
        "acknowledgements_page",
        "letter_of_recognition",
        "swag",
        "bounty",
        "other",
    },
    ("recognition_mechanisms", "commitment"): {"explicit", "discretionary", "absent", "unknown"},
    ("permitted_assets", "mode"): {"whitebox", "blackbox", "unspecified"},
    ("exclusions", "kind"): {"asset", "environment", "report_type", "vulnerability_class"},
    ("eligibility_conditions", "kind"): {
        "age",
        "employment",
        "individual_only",
        "first_reporter",
        "declaration",
        "prior_conduct",
        "payment_method",
        "other",
    },
    ("reporting", "channels_status"): {"listed", "none_published", "unassessed"},
    ("reporting", "kind"): {"email", "form", "platform", "github-advisory", "other"},
    ("reporting", "stage"): {"acknowledgement", "triage", "first_response", "fix", "unspecified"},
    ("reporting", "day_type"): {"calendar", "working", "unspecified"},
    ("reporting", "strength"): {"commitment", "best_effort", "advice"},
    ("correction_log", "kind"): {"reader_error", "policy_change", "undetermined"},
    ("correction_log", "found_by"): {"ai_assisted_reconciliation", "human_review"},
    ("verification", "status"): {"draft", "verified"},
}
# prior_acknowledgements.kind shares the recognition vocabulary (the doc says so by reference).
ENUM_ALIASES = {("prior_acknowledgements", "kind"): ("recognition_mechanisms", "type")}
for _alias, _target in ENUM_ALIASES.items():
    ENUM_VALUES[_alias] = ENUM_VALUES[_target]


def _schema_rows() -> dict[tuple[str, str], str]:
    """Map (section, field) to the schema doc's table row for it."""
    text = SCHEMA_DOC.read_text(encoding="utf-8")
    chapter = text.split("\n## Fields", 1)[1].split("\n## Phase 1b validation", 1)[0]
    rows: dict[tuple[str, str], str] = {}
    section: str | None = None
    for line in chapter.splitlines():
        heading = re.match(r"^### `([a-z0-9_]+)`", line)
        if heading:
            section = heading.group(1)
            continue
        row = re.match(r"^\| `([a-z0-9_]+)` \|", line)
        if row and section:
            rows[(section, row.group(1))] = line
    return rows


def _enum_violations(lines: list[str]) -> list[str]:
    """Enum-valued scalar lines (tracked by top-level section) whose value is not allowed."""
    problems: list[str] = []
    section = ""
    for line in lines:
        top = TOP_KEY_RE.match(line)
        if top:
            section = top.group(1)
        key = KEY_RE.match(line)
        value = re.match(r"^\s*(?:-\s+)?[A-Za-z0-9_]+:\s*([^\s#]+)", line)
        if not (key and value) or (section, key.group(1)) not in ENUM_VALUES:
            continue
        if value.group(1).strip("\"'") not in ENUM_VALUES[(section, key.group(1))]:
            problems.append(f"{section}.{key.group(1)}: {value.group(1)}")
    return problems


def test_schema_enum_values_are_all_documented() -> None:
    rows = _schema_rows()
    missing = []
    for (section, field), allowed in ENUM_VALUES.items():
        row = rows.get((section, field))
        if row is None:
            missing.append(f"{section}.{field}: no row in the schema doc")
            continue
        if (section, field) in ENUM_ALIASES:
            target = ".".join(ENUM_ALIASES[(section, field)])
            if f"`{target}`" not in row:
                missing.append(f"{section}.{field}: must point to `{target}`")
            continue
        missing += [f"{section}.{field}: `{v}`" for v in sorted(allowed) if f"`{v}`" not in row]
    assert not missing, missing


def test_permitted_asset_modes_are_exactly_three() -> None:
    row = _schema_rows()[("permitted_assets", "mode")]
    notes = row.split("|")[4]
    listed = set(re.findall(r"`([a-z]+)`", notes.split(".")[0]))
    assert listed == {"whitebox", "blackbox", "unspecified"}


@pytest.mark.parametrize("lines_fn", [_example_lines, _template_lines])
def test_example_and_template_enum_values_are_allowed(lines_fn) -> None:  # noqa: ANN001
    assert not _enum_violations(lines_fn())


def test_schema_version_is_consistent() -> None:
    doc = SCHEMA_DOC.read_text(encoding="utf-8")
    assert doc.startswith(f"# Organisation record schema (v{SCHEMA_VERSION}")
    assert re.search(rf"^\| {re.escape(SCHEMA_VERSION)} \|", doc, re.MULTILINE)
    for lines in (_example_lines(), _template_lines()):
        assert f'schema_version: "{SCHEMA_VERSION}"' in [ln.strip() for ln in lines]


def test_protocol_version_and_template_agree_on_schema() -> None:
    protocol = PROTOCOL.read_text(encoding="utf-8")
    assert protocol.startswith("# Organisation research protocol (v0.2)")
    assert f'`schema_version: "{SCHEMA_VERSION}"`' in protocol


def test_unspecified_mode_never_leaks_into_manifests() -> None:
    manifest = SCOPE_EXAMPLE.read_text(encoding="utf-8")
    assert re.search(r"^\s*mode:\s*whitebox\s*#\s*whitebox \| blackbox\s*$", manifest, re.M)
    assert "unspecified" not in manifest


def test_unspecified_meaning_is_documented_as_granting_nothing() -> None:
    doc = SCHEMA_DOC.read_text(encoding="utf-8")
    assert "does not state a testing method" in doc
    assert "never grants permission" in doc
    assert "never becomes a manifest mode" in doc
    assert "grant no permission" in RESEARCH_README.read_text(encoding="utf-8")


def test_restricted_means_no_release_condition_and_never_infers_permission() -> None:
    doc = SCHEMA_DOC.read_text(encoding="utf-8")
    assert "states **no release condition**" in doc
    assert "does **not** become permitted after an assumed period" in doc
    assert "`restricted`, `forbidden` and `unknown` mean the same thing" in doc


@pytest.mark.parametrize("path", [SCHEMA_DOC, PROTOCOL, RESEARCH_README])
def test_human_read_on_is_human_only_everywhere(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert re.search(r"never set[^.]*`human_read_on`", text), path.name


@pytest.mark.parametrize("path", [SCHEMA_DOC, PROTOCOL])
def test_ai_checking_never_counts_as_a_human_read(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "never qualifies" in text, path.name


@pytest.mark.parametrize("lines_fn", [_example_lines, _template_lines])
def test_example_and_template_leave_human_fields_null(lines_fn) -> None:  # noqa: ANN001
    lines = [ln.strip() for ln in lines_fn()]
    human = [
        ln for ln in lines if ln.startswith(("human_read_on:", "verified_by:", "verified_on:"))
    ]
    assert human
    assert all(re.match(r"^[a-z_]+:\s*null\b", ln) for ln in human), human


def test_protocol_covers_reader_errors_ai_use_and_correction_log() -> None:
    text = PROTOCOL.read_text(encoding="utf-8")
    for needle in ("reader_error", "policy_change", "undetermined", "## 1a. AI-assisted work"):
        assert needle in text, needle
    assert "Do not invent" in SCHEMA_DOC.read_text(encoding="utf-8")
    assert "append-only" in SCHEMA_DOC.read_text(encoding="utf-8").lower()


def test_phase_1b_validation_names_dependency_rules() -> None:
    doc = SCHEMA_DOC.read_text(encoding="utf-8")
    assert "Missing dependency IDs" in doc
    assert "Circular dependencies" in doc
    assert "never stronger than" in doc


def _example_mechanism_refs() -> tuple[set[str], list[tuple[str, str]]]:
    """(ids, [(owner id, referenced id)]) for depends_on / conflicts_with in the example."""
    ids: set[str] = set()
    refs: list[tuple[str, str]] = []
    in_block = False
    owner = ""
    collecting = False
    for line in _example_lines():
        if TOP_KEY_RE.match(line):
            in_block = line.startswith("recognition_mechanisms:")
            collecting = False
            continue
        if not in_block:
            continue
        ident = re.match(r"^\s*-\s+id:\s*([a-z0-9-]+)", line)
        if ident:
            owner = ident.group(1)
            ids.add(owner)
            collecting = False
            continue
        rel = re.match(r"^\s*(?:depends_on|conflicts_with):\s*(.*?)\s*(?:#.*)?$", line)
        if rel:
            flow = rel.group(1)
            collecting = flow == ""
            refs += [(owner, r.strip()) for r in flow.strip("[]").split(",") if r.strip()]
            continue
        item = re.match(r"^\s+-\s+([a-z0-9-]+)\s*(?:#.*)?$", line)
        if collecting and item:
            refs.append((owner, item.group(1)))
        else:
            collecting = False
    return ids, refs


def test_example_mechanism_references_resolve_and_are_not_self_references() -> None:
    ids, refs = _example_mechanism_refs()
    assert ids and refs, "the example should demonstrate depends_on"
    assert all(ref in ids for _, ref in refs), refs
    assert all(owner != ref for owner, ref in refs), refs


# --- effective commitment: an executable specification of the schema doc's rule -------------
# Phase 1b reimplements this in `organisations.scoring`; these cases then move there.

RANK = {"absent": 0, "unknown": 1, "discretionary": 2, "explicit": 3}


def effective_commitments(mechs: dict[str, dict]) -> dict[str, str]:
    """Return id -> effective commitment, or raise ValueError for an invalid graph.

    Each mechanism: {"commitment", "type", "depends_on": [...], "conflicts_with": [...]}.
    """
    for mid, mech in mechs.items():
        for relation in ("depends_on", "conflicts_with"):
            for ref in mech[relation]:
                if ref not in mechs:
                    raise ValueError(f"{mid}: unknown id {ref!r} in {relation}")
                if ref == mid:
                    raise ValueError(f"{mid}: refers to itself in {relation}")
        if set(mech["depends_on"]) & set(mech["conflicts_with"]):
            raise ValueError(f"{mid}: both depends on and conflicts with the same id")
        for ref in mech["conflicts_with"]:
            if mid not in mechs[ref]["conflicts_with"]:
                raise ValueError(f"{mid}: conflict with {ref!r} is not reciprocal")
            if mechs[ref]["type"] != mech["type"]:
                raise ValueError(f"{mid}: conflicts with a different type")
    state: dict[str, int] = {}

    def visit(node: str, path: list[str]) -> None:
        if state.get(node) == 2:
            return
        if state.get(node) == 1:
            raise ValueError("circular dependency: " + " -> ".join([*path, node]))
        state[node] = 1
        for dep in mechs[node]["depends_on"]:
            visit(dep, [*path, node])
        state[node] = 2

    for mid in mechs:
        visit(mid, [])
    result: dict[str, str] = {}
    for mid in mechs:
        reach, todo = {mid}, [mid]
        while todo:
            node = todo.pop()
            for nxt in (*mechs[node]["depends_on"], *mechs[node]["conflicts_with"]):
                if nxt not in reach:
                    reach.add(nxt)
                    todo.append(nxt)
        result[mid] = min((mechs[n]["commitment"] for n in reach), key=RANK.__getitem__)
    return result


def _mech(commitment: str, deps=(), conflicts=(), type_="bounty") -> dict:  # noqa: ANN001
    return {
        "commitment": commitment,
        "type": type_,
        "depends_on": list(deps),
        "conflicts_with": list(conflicts),
    }


def test_effective_worked_examples_from_the_schema_doc() -> None:
    reward = {"bounty": _mech("discretionary"), "hof": _mech("explicit", ["bounty"], type_="x")}
    assert effective_commitments(reward) == {"bounty": "discretionary", "hof": "discretionary"}
    conflict = {
        "a": _mech("explicit", conflicts=["b"]),
        "b": _mech("discretionary", conflicts=["a"]),
    }
    assert effective_commitments(conflict) == {"a": "discretionary", "b": "discretionary"}
    unknown_dep = {"b": _mech("unknown"), "s": _mech("explicit", ["b"], type_="swag")}
    assert effective_commitments(unknown_dep)["s"] == "unknown"
    absent_dep = {"b": _mech("absent"), "s": _mech("explicit", ["b"], type_="swag")}
    assert effective_commitments(absent_dep)["s"] == "absent"


@pytest.mark.parametrize(
    ("mechs", "message"),
    [
        ({"a": _mech("explicit", ["ghost"])}, "unknown id 'ghost'"),
        ({"a": _mech("explicit", conflicts=["ghost"])}, "unknown id 'ghost'"),
        ({"a": _mech("explicit", ["a"])}, "refers to itself"),
        (
            {"a": _mech("explicit", ["b"]), "b": _mech("explicit", ["a"])},
            "circular dependency: a -> b -> a",
        ),
        (
            {
                "a": _mech("explicit", ["b"]),
                "b": _mech("explicit", ["c"]),
                "c": _mech("explicit", ["a"]),
            },
            "circular dependency",
        ),
        (
            {"a": _mech("explicit", conflicts=["b"]), "b": _mech("explicit")},
            "not reciprocal",
        ),
        (
            {
                "a": _mech("explicit", conflicts=["b"]),
                "b": _mech("explicit", conflicts=["a"], type_="swag"),
            },
            "different type",
        ),
        (
            {
                "a": _mech("explicit", ["b"], ["b"]),
                "b": _mech("explicit", conflicts=["a"]),
            },
            "both depends on and conflicts",
        ),
    ],
)
def test_effective_commitment_rejects_invalid_graphs(mechs: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        effective_commitments(mechs)


def _fixed_point(mechs: dict[str, dict]) -> dict[str, str]:
    """An independent, simpler computation: start strong, lower until nothing changes."""
    eff = {mid: m["commitment"] for mid, m in mechs.items()}
    changed = True
    while changed:
        changed = False
        for mid, m in mechs.items():
            for other in (*m["depends_on"], *m["conflicts_with"]):
                if RANK[eff[other]] < RANK[eff[mid]]:
                    eff[mid] = eff[other]
                    changed = True
    return eff


def test_effective_commitment_is_never_stronger_than_anything_it_depends_on_exhaustively() -> None:
    names = ["a", "b", "c"]
    dep_pairs = [(x, y) for x in names for y in names if x != y]
    conflict_pairs = [("a", "b"), ("a", "c"), ("b", "c")]
    checked = 0
    for dep_bits, conf_bits, commits in product(
        product([False, True], repeat=len(dep_pairs)),
        product([False, True], repeat=len(conflict_pairs)),
        product(RANK, repeat=len(names)),
    ):
        deps = {
            n: [y for (x, y), on in zip(dep_pairs, dep_bits, strict=True) if on and x == n]
            for n in names
        }
        confs: dict[str, list[str]] = {n: [] for n in names}
        for (x, y), on in zip(conflict_pairs, conf_bits, strict=True):
            if on:
                confs[x].append(y)
                confs[y].append(x)
        mechs = {
            n: {
                "commitment": c,
                "type": "bounty",
                "depends_on": deps[n],
                "conflicts_with": confs[n],
            }
            for n, c in zip(names, commits, strict=True)
        }
        # Expected validity, computed independently: a cycle via transitive closure, or an overlap.
        reach = {n: set(deps[n]) for n in names}
        for _ in names:
            for n in names:
                for m in list(reach[n]):
                    reach[n] |= reach[m]
        has_cycle = any(n in reach[n] for n in names)
        overlap = any(set(deps[n]) & set(confs[n]) for n in names)
        if has_cycle or overlap:
            with pytest.raises(ValueError):
                effective_commitments(mechs)
            continue
        eff = effective_commitments(mechs)
        checked += 1
        assert eff == _fixed_point(mechs)
        reversed_order = dict(reversed(list(mechs.items())))
        assert effective_commitments(reversed_order) == eff
        for n in names:
            assert RANK[eff[n]] <= RANK[mechs[n]["commitment"]]
            for other in (*deps[n], *confs[n]):
                assert RANK[eff[n]] <= RANK[eff[other]]
                assert RANK[eff[n]] <= RANK[mechs[other]["commitment"]]
        for n in names:
            for other in confs[n]:
                assert eff[n] == eff[other]
    assert checked > 1000


# --- rubric 0.1.1: documentation clarifications must not move any point or threshold ---------

RUBRIC_POINTS = {
    "A1": "40", "A2": "20", "A3": "10", "A4": "15", "A5": "10", "A6": "5",
    "B1": "0-50", "B2": "15", "B3": "15", "B4": "20",
    "C1": "30", "C2": "25", "C3": "15", "C4": "20", "C5": "10",
    "D1": "25", "D2": "25", "D3": "20", "D4": "20", "D5": "10",
}  # fmt: skip


def test_rubric_points_and_thresholds_are_unchanged() -> None:
    text = RUBRIC.read_text(encoding="utf-8")
    points = {
        m.group(1): m.group(2)
        for m in re.finditer(r"^\| ([A-D]\d) \|.*\| (\d+(?:-\d+)?) \|$", text, re.MULTILINE)
    }
    assert points == RUBRIC_POINTS
    assert "C raw >= threshold** (default 50)" in text
    assert "C coverage >= 80%" in text


def test_rubric_version_and_clarifications_are_documented() -> None:
    text = RUBRIC.read_text(encoding="utf-8")
    assert text.startswith(f"# Recognition scoring (rubric v{RUBRIC_VERSION}")
    assert re.search(rf"^\| {re.escape(RUBRIC_VERSION)} \|.*No criterion's points", text, re.M)
    section = text.split("## Clarifications in 0.1.1", 1)[1].split("\n## ", 1)[0]
    for needle in ("effective", "published_period", "unspecified"):
        assert needle in section, needle


# --- pilot organisation records, migrated to schema v0.2 ---------------------------------------
# Stdlib-only, line-oriented checks of research/organisations/*.yaml. A small parser reads the
# regular layout of these files (it is NOT a YAML parser); Phase 1b replaces it with real
# validation. Each check function returns a list of problems, so the same checks run on the real
# records and on deliberately broken copies (the mutation tests below).

RECORDS_DIR = ROOT / "research" / "organisations"
FINDINGS = ROOT / "docs" / "phase0-pilot-findings.md"
RECORD_PATHS = sorted(RECORDS_DIR.glob("*.yaml"))
PILOT_IDS = {"who", "impactguru", "zepto", "paytm", "act-fibernet"}
READ_STATES = {"read_complete", "read_partial"}
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
DAYS_OR_UNKNOWN = re.compile(r"^(?:\d+|unknown)$")
LIST_SECTIONS = (
    "policy_sources",
    "recognition_mechanisms",
    "prior_acknowledgements",
    "permitted_assets",
    "exclusions",
    "prohibited_activities",
    "eligibility_conditions",
    "responsiveness_evidence",
    "blockers",
    "correction_log",
)
NESTED_LISTS = ("channels", "response_statements")


def _strip_comment(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith('"'):
        return raw[: raw.find('"', 1) + 1]
    return re.sub(r"\s+#.*$", "", raw)


def _unquote(raw: str) -> str:
    return raw[1:-1] if len(raw) >= 2 and raw[0] == raw[-1] == '"' else raw


def _sections(text: str) -> dict[str, dict]:
    """Top-level key -> {"inline": value on the key line, "lines": the lines beneath it}."""
    out: dict[str, dict] = {}
    current: str | None = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        top = TOP_KEY_RE.match(line)
        if top:
            current = top.group(1)
            inline = _unquote(_strip_comment(line.split(":", 1)[1]))
            out[current] = {"inline": inline, "lines": []}
        elif current is not None:
            out[current]["lines"].append(line)
    return out


def _mapping(lines: list[str], indent: int = 2) -> dict[str, str]:
    pattern = re.compile(rf"^ {{{indent}}}([A-Za-z_]\w*):\s*(.*)$")
    return {
        m.group(1): _unquote(_strip_comment(m.group(2)))
        for line in lines
        if (m := pattern.match(line))
    }


def _block(lines: list[str], key: str, indent: int = 2) -> list[str]:
    start = re.compile(rf"^ {{{indent}}}{key}:")
    sibling = re.compile(rf"^ {{{indent}}}[A-Za-z_]")
    out: list[str] = []
    inside = False
    for line in lines:
        if inside:
            if sibling.match(line):
                break
            out.append(line)
        elif start.match(line):
            inside = True
    return out


def _items(lines: list[str], base: int = 2) -> list[dict]:
    """Items of a list whose `- ` sits at column `base`; values are str, list or dict."""
    dash = re.compile(rf"^ {{{base}}}- ([A-Za-z_]\w*):\s*(.*)$")
    field = re.compile(rf"^ {{{base + 2}}}([A-Za-z_]\w*):\s*(.*)$")
    deeper = re.compile(rf"^ {{{base + 4}}}\S")
    items: list[dict] = []
    for idx, line in enumerate(lines):
        match = dash.match(line)
        if match:
            items.append({})
        else:
            match = field.match(line)
        if not match or not items:
            continue
        key, raw = match.group(1), _strip_comment(match.group(2))
        if raw:
            items[-1][key] = [] if raw == "[]" else _unquote(raw)
            continue
        sub: list[str] = []
        for follow in lines[idx + 1 :]:
            if not deeper.match(follow):
                break
            sub.append(follow.strip())
        if sub and sub[0].startswith("- "):
            items[-1][key] = [_unquote(_strip_comment(s[2:])) for s in sub]
        else:
            pairs = (s.split(":", 1) for s in sub)
            items[-1][key] = {k: _unquote(_strip_comment(v)) for k, v in pairs}
    return items


def _parse_record(text: str) -> dict:
    secs = _sections(text)

    def lines_of(name: str) -> list[str]:
        return secs.get(name, {"lines": []})["lines"]

    reporting = lines_of("reporting")
    rec: dict = {
        "sections": set(secs),
        "schema_version": secs.get("schema_version", {"inline": None})["inline"],
        "identity": _mapping(lines_of("identity")),
        "disclosure_policy": _mapping(lines_of("disclosure_policy")),
        "verification": _mapping(lines_of("verification")),
        "reporting": _mapping(reporting),
        "response_targets": _mapping(_block(reporting, "response_targets"), 4),
        "channels": _items(_block(reporting, "channels"), 4),
        "response_statements": _items(_block(reporting, "response_statements"), 4),
    }
    for name in LIST_SECTIONS:
        rec[name] = _items(lines_of(name))
    return rec


@cache
def _example_parsed() -> dict:
    return _parse_record(EXAMPLE_ORG.read_text(encoding="utf-8"))


def _is_null(value: object) -> bool:
    return value in (None, "null")


def _ai_only(rec: dict) -> bool:
    """AI-prepared and no human has read any source: the record may not claim absence."""
    no_human_read = all(_is_null(s.get("human_read_on")) for s in rec["policy_sources"])
    return rec["verification"].get("prepared_with_ai") == "true" and no_human_read


def _check_keys(rec: dict, text: str, stem: str) -> list[str]:
    example = _example_parsed()
    problems: list[str] = []
    if rec["sections"] != example["sections"]:
        problems.append(f"top-level keys differ: {sorted(rec['sections'] ^ example['sections'])}")
    for name in ("identity", "disclosure_policy", "verification", "reporting"):
        if set(rec[name]) != set(example[name]):
            problems.append(f"{name}: keys differ {sorted(set(rec[name]) ^ set(example[name]))}")
    for name in (*LIST_SECTIONS, *NESTED_LISTS):
        if not example[name]:
            continue
        wanted = set(example[name][0])
        problems += [
            f"{name}: keys differ {sorted(set(item) ^ wanted)}"
            for item in rec[name]
            if set(item) != wanted
        ]
    return problems


def _check_version_and_identity(rec: dict, text: str, stem: str) -> list[str]:
    problems: list[str] = []
    if rec["schema_version"] != SCHEMA_VERSION:
        problems.append(f"schema_version is {rec['schema_version']!r}, expected {SCHEMA_VERSION!r}")
    if not re.search(rf'^schema_version: "{re.escape(SCHEMA_VERSION)}"\s*$', text, re.M):
        problems.append("schema_version must be the quoted string")
    if rec["identity"].get("id") != stem:
        problems.append(f"identity.id {rec['identity'].get('id')!r} must equal the file name")
    return problems


def _check_draft_and_human_fields(rec: dict, text: str, stem: str) -> list[str]:
    problems: list[str] = []
    ver = rec["verification"]
    if ver.get("status") != "draft":
        problems.append(f"verification.status is {ver.get('status')!r}, expected draft")
    for key in ("verified_by", "verified_on", "next_review_due"):
        if not _is_null(ver.get(key)):
            problems.append(f"verification.{key} must be null")
    if ver.get("prepared_with_ai") != "true":
        problems.append("verification.prepared_with_ai must stay true")
    if ver.get("max_age_days") != "180":
        problems.append("verification.max_age_days must be 180")
    if re.search(r"^\s*(?:-\s+)?human_read_on:\s*(?!null\b)\S", text, re.M):
        problems.append("human_read_on must be null: no human review is evidenced in the repo")
    if any(e.get("found_by") == "human_review" for e in rec["correction_log"]):
        problems.append("correction_log claims human_review, which the repo does not evidence")
    if any(e.get("override") for e in rec["blockers"]):
        problems.append("blockers: overrides are human-only")
    return problems


def _check_retrieval_states(rec: dict, text: str, stem: str) -> list[str]:
    problems: list[str] = []
    urls = [s.get("url") for s in rec["policy_sources"]]
    if len(urls) != len(set(urls)):
        problems.append("policy_sources: duplicate url")
    for src in rec["policy_sources"]:
        status, url = src.get("retrieval_status"), src.get("url")
        attempted, retrieved = src.get("attempted_on"), src.get("retrieved_on")
        note = src.get("retrieval_note")
        if status in READ_STATES and (_is_null(attempted) or _is_null(retrieved)):
            problems.append(f"{url}: {status} needs attempted_on and retrieved_on")
        if status in {"read_partial", "unreadable"} and _is_null(note):
            problems.append(f"{url}: {status} needs a retrieval_note")
        if status == "unreadable" and (_is_null(attempted) or not _is_null(retrieved)):
            problems.append(f"{url}: unreadable needs attempted_on and a null retrieved_on")
        if status == "not_attempted" and not (_is_null(attempted) and _is_null(retrieved)):
            problems.append(f"{url}: not_attempted must have null attempted_on and retrieved_on")
        if status in {"unreadable", "not_attempted"} and not _is_null(src.get("human_read_on")):
            problems.append(f"{url}: human_read_on needs a source that was read")
    return problems


def _mechanism_graph(rec: dict) -> dict[str, dict]:
    return {
        m["id"]: {
            "commitment": m["commitment"],
            "type": m["type"],
            "depends_on": m["depends_on"],
            "conflicts_with": m["conflicts_with"],
        }
        for m in rec["recognition_mechanisms"]
    }


def _check_mechanisms(rec: dict, text: str, stem: str) -> list[str]:
    problems: list[str] = []
    ids = [m.get("id", "") for m in rec["recognition_mechanisms"]]
    if len(ids) != len(set(ids)):
        problems.append("recognition_mechanisms: ids are not unique")
    problems += [
        f"mechanism id {i!r} is not a slug"
        for i in ids
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", i)
    ]
    try:
        effective_commitments(_mechanism_graph(rec))
    except ValueError as err:
        problems.append(f"mechanism relationships: {err}")
    for mech in rec["recognition_mechanisms"]:
        commitment, quote = mech["commitment"], mech["quote"]
        if commitment in {"explicit", "discretionary"} and (
            _is_null(quote) or _is_null(mech["retrieved_on"]) or _is_null(mech["source_url"])
        ):
            problems.append(f"{mech['id']}: {commitment} needs quote, source_url and retrieved_on")
        if commitment in {"absent", "unknown"} and not _is_null(quote):
            problems.append(f"{mech['id']}: {commitment} must have a null quote")
        if commitment != "unknown" and _is_null(mech["retrieved_on"]):
            problems.append(f"{mech['id']}: retrieved_on may be null only when unknown")
    if _ai_only(rec):
        if any(m["commitment"] == "absent" for m in rec["recognition_mechanisms"]):
            problems.append("absent recorded from an AI read: only a complete human read may")
        if rec["disclosure_policy"].get("safe_harbour") == "absent":
            problems.append("safe_harbour: absent recorded from an AI read")
        if re.search(r"^\s*(?:-\s+)?\w+:\s*false\b", text, re.M):
            problems.append("false recorded from an AI read: only a complete human read may")
    if rec["disclosure_policy"].get("safe_harbour") in {"explicit", "implied"} and _is_null(
        rec["disclosure_policy"].get("safe_harbour_quote")
    ):
        problems.append("safe_harbour_quote is required for explicit or implied safe harbour")
    return problems


def _check_acknowledgements(rec: dict, text: str, stem: str) -> list[str]:
    problems: list[str] = []
    for ack in rec["prior_acknowledgements"]:
        exact, period = ack["published_on"], ack["published_period"]
        has_period = isinstance(period, dict)
        if _is_null(exact) == (not has_period):
            problems.append("acknowledgement: exactly one of published_on / published_period")
        if has_period:
            if set(period) != {"as_printed", "starts_on", "ends_on"}:
                problems.append(f"published_period keys differ: {sorted(period)}")
            elif not (
                ISO_DATE.match(period["starts_on"])
                and ISO_DATE.match(period["ends_on"])
                and period["starts_on"] <= period["ends_on"]
            ):
                problems.append(
                    f"published_period {period['as_printed']!r}: starts_on after ends_on"
                )
        if not _is_null(exact) and not ISO_DATE.match(exact):
            problems.append(f"published_on {exact!r} is not an ISO date")
        if not ack["credited_as"]:
            problems.append("acknowledgement: credited_as is required (unknown if not captured)")
    return problems


def _check_scope_and_reporting(rec: dict, text: str, stem: str) -> list[str]:
    problems: list[str] = []
    ai_only = _ai_only(rec)
    for asset in rec["permitted_assets"]:
        if ai_only and asset["mode"] != "unspecified":
            problems.append(
                f"{asset['asset']}: mode {asset['mode']!r}; no AI-read policy states a method"
            )
        if _is_null(asset["quote"]):
            problems.append(f"{asset['asset']}: quote is required")
    for name in ("exclusions", "prohibited_activities", "eligibility_conditions"):
        problems += [f"{name}: a quote is required" for i in rec[name] if _is_null(i["quote"])]
    reporting = rec["reporting"]
    status, channels = reporting.get("channels_status"), rec["channels"]
    if status == "listed" and not channels:
        problems.append("channels_status listed needs at least one channel")
    if status in {"none_published", "unassessed"} and channels:
        problems.append(f"channels_status {status} requires channels: []")
    if status == "none_published" and not any(
        b.get("code") == "no-reporting-channel" for b in rec["blockers"]
    ):
        problems.append("channels_status none_published needs a no-reporting-channel blocker")
    for key, value in rec["response_targets"].items():
        if not DAYS_OR_UNKNOWN.match(value):
            problems.append(f"response_targets.{key}: {value!r} is not plain days")
    for stmt in rec["response_statements"]:
        if not DAYS_OR_UNKNOWN.match(stmt["days"]):
            problems.append(f"response_statements: days {stmt['days']!r} is not a number")
    return problems


def _check_claims_cite_read_sources(rec: dict, text: str, stem: str) -> list[str]:
    read = {s["url"] for s in rec["policy_sources"] if s.get("retrieval_status") in READ_STATES}
    cited: list[tuple[str, str]] = [
        (f"mechanism {m['id']}", m["source_url"])
        for m in rec["recognition_mechanisms"]
        if not _is_null(m["quote"])
    ]
    cited += [(f"acknowledgement {a['url']}", a["url"]) for a in rec["prior_acknowledgements"]]
    for name in ("permitted_assets", "exclusions", "prohibited_activities"):
        cited += [(name, i["source_url"]) for i in rec[name]]
    cited += [("eligibility_conditions", i["source_url"]) for i in rec["eligibility_conditions"]]
    cited += [("response_statements", s["source_url"]) for s in rec["response_statements"]]
    return [
        f"{what}: {url} is not a read source in policy_sources"
        for what, url in cited
        if url not in read
    ]


def _check_correction_log(rec: dict, text: str, stem: str) -> list[str]:
    problems: list[str] = []
    for entry in rec["correction_log"]:
        label = entry.get("field", "?")
        if entry["kind"] in {"reader_error", "policy_change"} and _is_null(entry["evidence"]):
            problems.append(f"correction_log {label}: {entry['kind']} needs evidence")
        if _is_null(entry["logged_on"]):
            problems.append(f"correction_log {label}: logged_on is required")
        elif not _is_null(entry["found_on"]) and entry["found_on"] > entry["logged_on"]:
            problems.append(f"correction_log {label}: found_on is after logged_on")
        if not (entry["was"] and entry["now"] and entry["field"]):
            problems.append(f"correction_log {label}: was, now and field are required")
    return problems


def _check_values(rec: dict, text: str, stem: str) -> list[str]:
    body = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    problems = [f"enum: {v}" for v in _enum_violations(body)]
    problems += [
        f"yes/no/on/off boolean word: {ln.strip()}" for ln in body if YAML11_BOOL_WORDS.match(ln)
    ]
    today = date.today().isoformat()
    for section, key in (
        ("policy_sources", "attempted_on"),
        ("policy_sources", "retrieved_on"),
        ("recognition_mechanisms", "retrieved_on"),
        ("prior_acknowledgements", "published_on"),
        ("prior_acknowledgements", "observed_on"),
        ("correction_log", "logged_on"),
        ("correction_log", "found_on"),
    ):
        for item in rec[section]:
            value = item[key]
            if _is_null(value):
                continue
            if not ISO_DATE.match(value):
                problems.append(f"{section}.{key}: {value!r} is not an ISO date")
            elif value > today:
                problems.append(f"{section}.{key}: {value} is in the future")
    return problems


RECORD_CHECKS = {
    "keys": _check_keys,
    "version": _check_version_and_identity,
    "draft": _check_draft_and_human_fields,
    "retrieval": _check_retrieval_states,
    "mechanisms": _check_mechanisms,
    "acknowledgements": _check_acknowledgements,
    "scope_and_reporting": _check_scope_and_reporting,
    "citations": _check_claims_cite_read_sources,
    "correction_log": _check_correction_log,
    "values": _check_values,
}


def _record_problems(text: str, stem: str) -> list[str]:
    rec = _parse_record(text)
    return [f"{name}: {p}" for name, check in RECORD_CHECKS.items() for p in check(rec, text, stem)]


SECRET_PATTERNS = {
    "credential assignment": re.compile(
        r"(?i)\b(?:password|passwd|pwd|passphrase|secret|api[_-]?key|token)\b\s*[:=]\s*[^\s#]+"
    ),
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    "bearer token": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{20,}"),
    "URL with credentials": re.compile(r"://[^/\s:@]+:[^/\s@]+@"),
    "personal mailbox": re.compile(r"(?i)@(?:gmail|outlook|yahoo|hotmail|icloud)\."),
    "local path": re.compile(r"/Users/|/home/[a-z]"),
}


def _secret_hits(text: str) -> list[str]:
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text)]


def _record_text(stem: str) -> str:
    return (RECORDS_DIR / f"{stem}.yaml").read_text(encoding="utf-8")


def test_pilot_records_are_present() -> None:
    assert {p.stem for p in RECORD_PATHS} >= PILOT_IDS


@pytest.mark.parametrize("check", sorted(RECORD_CHECKS))
def test_pilot_records_pass_each_check(check: str) -> None:
    """Version, drafts, human fields, retrieval states, references, periods, log and values."""
    for path in RECORD_PATHS:
        text = path.read_text(encoding="utf-8")
        problems = RECORD_CHECKS[check](_parse_record(text), text, path.stem)
        assert not problems, f"{path.name}: {problems}"


@pytest.mark.parametrize("path", RECORD_PATHS, ids=lambda p: p.stem)
def test_record_contains_no_credentials_or_secrets(path: Path) -> None:
    assert not _secret_hits(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("bad", "label"),
    [
        ("password: hunter2", "credential assignment"),
        ("login token = abc123", "credential assignment"),
        ("-----BEGIN RSA PRIVATE KEY-----", "private key block"),
        ("AKIAABCDEFGHIJKLMNOP", "AWS access key"),
        ("ghp_abcdefghijklmnopqrstuvwxyz", "GitHub token"),
        ("https://user:pw@example.org/", "URL with credentials"),
        ("someone@gmail.com", "personal mailbox"),
        ("/Users/someone/project", "local path"),
    ],
)
def test_secret_detector_fires(bad: str, label: str) -> None:
    assert label in _secret_hits(bad)


def test_secret_detector_allows_the_ordinary_wording_in_records() -> None:
    assert not _secret_hits("the same bullet shows a shared test-portal credential; not recorded")


def test_impactguru_credential_is_never_recorded() -> None:
    text = _record_text("impactguru")
    assert "NOT recorded" in text
    assert not _secret_hits(text)


def test_pilot_records_have_a_fixed_shape_per_record() -> None:
    counts = {
        stem: {
            "sources": len((rec := _parse_record(_record_text(stem)))["policy_sources"]),
            "acks": len(rec["prior_acknowledgements"]),
            "assets": len(rec["permitted_assets"]),
            "exclusions": len(rec["exclusions"]),
            "eligibility": len(rec["eligibility_conditions"]),
            "statements": len(rec["response_statements"]),
            "log": len(rec["correction_log"]),
        }
        for stem in sorted(PILOT_IDS)
    }
    assert counts == {
        "act-fibernet": dict(
            sources=2, acks=0, assets=1, exclusions=0, eligibility=1, statements=1, log=6
        ),
        "impactguru": dict(
            sources=2, acks=5, assets=2, exclusions=2, eligibility=0, statements=1, log=3
        ),
        "paytm": dict(
            sources=4, acks=34, assets=10, exclusions=3, eligibility=1, statements=1, log=2
        ),
        "who": dict(sources=2, acks=6, assets=1, exclusions=1, eligibility=0, statements=0, log=2),
        "zepto": dict(
            sources=1, acks=0, assets=0, exclusions=0, eligibility=0, statements=0, log=0
        ),
    }


def test_zepto_policy_source_stays_unreadable_and_nothing_is_claimed() -> None:
    rec = _parse_record(_record_text("zepto"))
    (source,) = rec["policy_sources"]
    assert source["retrieval_status"] == "unreadable"
    assert source["attempted_on"] == "2026-12-18"
    assert source["retrieved_on"] == "null"
    assert source["human_read_on"] == "null"
    (mech,) = rec["recognition_mechanisms"]
    assert (mech["commitment"], mech["quote"], mech["retrieved_on"]) == ("unknown", "null", "null")
    assert rec["reporting"]["channels_status"] == "unassessed"
    assert rec["channels"] == []
    for section in (
        "permitted_assets",
        "exclusions",
        "prohibited_activities",
        "eligibility_conditions",
    ):
        assert rec[section] == [], section
    assert rec["disclosure_policy"]["public_disclosure_permitted"] == "unknown"


def test_partially_read_sources_say_so() -> None:
    partial = {
        stem: sorted(
            s["url"]
            for s in _parse_record(_record_text(stem))["policy_sources"]
            if s["retrieval_status"] == "read_partial"
        )
        for stem in ("who", "impactguru")
    }
    assert partial == {
        "who": [
            "https://www.who.int/about/cybersecurity/vulnerability-hall-of-fame/ethical-hacker-list"
        ],
        "impactguru": ["https://www.impactguru.com/hall-of-fame"],
    }


# Effective commitments, computed with the reference implementation above (never stored).
EXPECTED_EFFECTIVE = {
    "who": {"hall-of-fame": "explicit", "bounty": "unknown"},
    "impactguru": {
        "bounty": "discretionary",
        "hall-of-fame": "discretionary",
        "certificate": "discretionary",
    },
    "zepto": {"hall-of-fame": "unknown"},
    "paytm": {
        "bounty": "explicit",
        "certificate": "discretionary",
        "hall-of-fame": "discretionary",
    },
    "act-fibernet": {
        "bounty-award-schedule": "discretionary",
        "bounty-sole-discretion": "discretionary",
        "bounty-not-obliged": "discretionary",
        "hall-of-fame": "unknown",
    },
}


@pytest.mark.parametrize("stem", sorted(EXPECTED_EFFECTIVE))
def test_effective_commitments_of_the_pilot_records(stem: str) -> None:
    graph = _mechanism_graph(_parse_record(_record_text(stem)))
    eff = effective_commitments(graph)
    assert eff == EXPECTED_EFFECTIVE[stem]
    for mid, mech in graph.items():
        assert RANK[eff[mid]] <= RANK[mech["commitment"]]


def test_impactguru_stated_commitments_are_explicit_but_effectively_discretionary() -> None:
    graph = _mechanism_graph(_parse_record(_record_text("impactguru")))
    for mid in ("hall-of-fame", "certificate"):
        assert graph[mid]["commitment"] == "explicit"
        assert graph[mid]["depends_on"] == ["bounty"]
    assert graph["bounty"]["commitment"] == "discretionary"
    assert effective_commitments(graph)["hall-of-fame"] == "discretionary"


def test_act_bounty_statements_conflict_and_the_weakest_wins() -> None:
    graph = _mechanism_graph(_parse_record(_record_text("act-fibernet")))
    assert graph["bounty-award-schedule"]["commitment"] == "explicit"
    assert set(graph["bounty-award-schedule"]["conflicts_with"]) == {
        "bounty-sole-discretion",
        "bounty-not-obliged",
    }
    assert {graph[m]["type"] for m in graph if m.startswith("bounty")} == {"bounty"}


def test_dropping_a_dependency_changes_the_effective_commitment() -> None:
    text = _record_text("impactguru").replace(
        "    depends_on:\n      - bounty\n", "    depends_on: []\n"
    )
    eff = effective_commitments(_mechanism_graph(_parse_record(text)))
    assert eff["hall-of-fame"] == "explicit"


def test_paytm_certificate_is_not_tied_to_the_bounty_and_keeps_its_tiers() -> None:
    rec = _parse_record(_record_text("paytm"))
    cert = next(m for m in rec["recognition_mechanisms"] if m["id"] == "certificate")
    assert cert["depends_on"] == []
    assert cert["tiers"] == ["Standard", "Bronze", "Silver", "Gold", "Platinum"]


def test_published_periods_match_the_counts_on_file() -> None:
    def periods(stem: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for ack in _parse_record(_record_text(stem))["prior_acknowledgements"]:
            label = ack["published_period"]["as_printed"]
            out[label] = out.get(label, 0) + 1
        return out

    assert periods("paytm") == {
        "2026": 2, "2025": 1, "2024": 1, "2021": 3, "2020": 3, "2019": 3, "2018": 6, "2017": 15,
    }  # fmt: skip
    assert periods("impactguru") == {"July 2026 - September 2026": 4, "April 2026 - June 2026": 1}
    paytm = _parse_record(_record_text("paytm"))["prior_acknowledgements"]
    for ack in paytm:
        year = ack["published_period"]["as_printed"]
        assert ack["published_period"]["starts_on"] == f"{year}-01-01"
        assert ack["published_period"]["ends_on"] == f"{year}-12-31"


def test_who_acknowledgement_dates_are_the_six_on_file() -> None:
    dates = [
        a["published_on"] for a in _parse_record(_record_text("who"))["prior_acknowledgements"]
    ]
    assert dates == [
        "2026-10-23", "2026-10-03", "2026-09-29", "2026-09-28", "2026-09-26", "2026-09-25",
    ]  # fmt: skip
    assert all(
        a["credited_as"] == "unknown"
        for a in _parse_record(_record_text("who"))["prior_acknowledgements"]
    )


def test_who_bounty_is_not_recorded_as_absent() -> None:
    graph = _mechanism_graph(_parse_record(_record_text("who")))
    assert graph["bounty"]["commitment"] == "unknown"


def test_unspecified_assets_grant_nothing_and_never_become_a_manifest_mode() -> None:
    for stem in sorted(PILOT_IDS):
        for asset in _parse_record(_record_text(stem))["permitted_assets"]:
            assert asset["mode"] == "unspecified"
    assert "unspecified" not in SCOPE_EXAMPLE.read_text(encoding="utf-8")


def test_correction_log_entries_are_reader_errors_found_by_ai_assisted_reconciliation() -> None:
    entries = [
        e for stem in sorted(PILOT_IDS) for e in _parse_record(_record_text(stem))["correction_log"]
    ]
    assert len(entries) == 13
    assert {e["kind"] for e in entries} == {"reader_error"}
    assert {e["found_by"] for e in entries} == {"ai_assisted_reconciliation"}
    assert {e["logged_on"] for e in entries} == {"2026-12-19"}
    assert {e["found_on"] for e in entries} <= {"2026-12-18", "2026-12-19"}


def test_migrated_records_still_point_to_the_unchanged_prose_drafts() -> None:
    for stem in sorted(PILOT_IDS):
        assert (RECORDS_DIR / f"{stem}.md").exists()
        assert f"research/organisations/{stem}.md" in _record_text(stem)


# --- deliberately broken copies: every check must notice (the mutation tests) ---------------------


def _sub(pattern: str, repl: str, count: int = 1):  # noqa: ANN202
    return lambda text: re.sub(pattern, repl, text, count=count, flags=re.M)


def _rep(old: str, new: str, count: int = 1):  # noqa: ANN202
    return lambda text: text.replace(old, new, count)


MUTATIONS = [
    ("who", _rep('schema_version: "0.2"', 'schema_version: "0.1"'), "schema_version"),
    ("who", _rep('schema_version: "0.2"', "schema_version: 0.2"), "quoted string"),
    ("who", _rep("human_read_on: null", "human_read_on: 2026-12-19"), "human_read_on"),
    ("who", _rep("status: draft", "status: verified"), "verification.status"),
    ("who", _rep("status: draft", "status: stale"), "verification.status"),
    ("who", _rep("verified_by: null", "verified_by: someone"), "verified_by"),
    ("who", _rep("verified_on: null", "verified_on: 2026-12-19"), "verified_on"),
    ("who", _rep("prepared_with_ai: true", "prepared_with_ai: false"), "prepared_with_ai"),
    ("who", _rep("found_by: ai_assisted_reconciliation", "found_by: human_review"), "human_review"),
    ("who", _rep("identity:\n  id: who", "identity:\n  id: other"), "file name"),
    ("who", _rep("\ncorrection_log:", "\ncorrection_history:"), "top-level keys"),
    (
        "who",
        _rep(
            "    retrieval_status: read_complete\n",
            "    retrieval_status: read_complete\n    extra: 1\n",
        ),
        "keys differ",
    ),
    (
        "who",
        _rep("commitment: unknown            # was", "commitment: absent            # was"),
        "absent",
    ),
    ("who", _rep("requires_nda: unknown", "requires_nda: no"), "boolean word"),
    ("who", _rep("kind: report_type", "kind: report"), "exclusions.kind"),
    ("who", _sub(r"^    quote: \"Once.*$", "    quote: null"), "needs quote"),
    (
        "who",
        _sub(
            r"(source_url: )\S+(\n    quote: \"Once)",
            r"\1https://example.invalid/x\n\2",
        ),
        "not a read source",
    ),
    (
        "who",
        _sub(
            r"(read_partial\n(?:    .*\n){2}    retrieval_note: ).*",
            r"\1null",
        ),
        "retrieval_note",
    ),
    ("who", _rep("retrieved_on: 2026-12-18", "retrieved_on: 2999-01-01"), "future"),
    ("who", _rep("published_on: 2026-10-23", "published_on: 23 October 2026"), "ISO date"),
    ("who", _rep("kind: reader_error", "kind: reader_mistake"), "correction_log.kind"),
    ("who", _sub(r"^    evidence: .*$", "    evidence: null"), "needs evidence"),
    ("who", _sub(r"found_on: 2026-12-18", "found_on: 2026-12-25"), "after logged_on"),
    (
        "zepto",
        _rep("retrieval_status: unreadable", "retrieval_status: read_complete"),
        "retrieved_on",
    ),
    ("zepto", _sub(r"retrieval_note: .*", "retrieval_note: null"), "retrieval_note"),
    (
        "zepto",
        _rep(
            "retrieved_on: null\n    retrieval_note", "retrieved_on: 2026-12-18\n    retrieval_note"
        ),
        "unreadable",
    ),
    ("zepto", _rep("channels_status: unassessed", "channels_status: listed"), "needs at least one"),
    (
        "zepto",
        _rep("channels_status: unassessed", "channels_status: none_published"),
        "no-reporting-channel",
    ),
    ("impactguru", _rep("human_read_on: null", "human_read_on: 2026-12-19", 2), "human_read_on"),
    ("impactguru", _rep("      - bounty\n", "      - no-such-id\n"), "no-such-id"),
    (
        "impactguru",
        _rep("    depends_on: []\n", "    depends_on:\n      - hall-of-fame\n"),
        "circular",
    ),
    ("impactguru", _rep("published_on: null", "published_on: 2026-07-01"), "exactly one"),
    (
        "impactguru",
        _rep("starts_on: 2026-07-01", "starts_on: 2026-10-01"),
        "starts_on after ends_on",
    ),
    ("impactguru", _rep("id: certificate", "id: hall-of-fame"), "not unique"),
    ("impactguru", _rep("mode: unspecified", "mode: whitebox"), "no AI-read policy"),
    (
        "act-fibernet",
        _rep("    conflicts_with:\n      - bounty-award-schedule\n", "    conflicts_with: []\n"),
        "reciprocal",
    ),
    (
        "act-fibernet",
        _sub(r"^  safe_harbour_quote: \".*\"$", "  safe_harbour_quote: null"),
        "safe_harbour_quote",
    ),
    (
        "act-fibernet",
        _rep("  safe_harbour: explicit", "  safe_harbour: absent"),
        "safe_harbour: absent",
    ),
    ("act-fibernet", _rep("days: 5", "days: five"), "not a number"),
    ("paytm", _rep("mode: unspecified", "mode: blackbox"), "no AI-read policy"),
    ("paytm", _rep("ack_days: unknown", "ack_days: 7 working days"), "not plain days"),
]


@pytest.mark.parametrize(
    ("stem", "mutate", "needle"),
    MUTATIONS,
    ids=lambda v: v if isinstance(v, str) else None,
)
def test_each_check_notices_a_broken_record(stem: str, mutate, needle: str) -> None:  # noqa: ANN001
    original = _record_text(stem)
    broken = mutate(original)
    assert broken != original, "the mutation did not change the record"
    problems = _record_problems(broken, stem)
    assert any(needle in p for p in problems), (needle, problems)


def test_the_unmutated_records_have_no_problems() -> None:
    for path in RECORD_PATHS:
        assert _record_problems(path.read_text(encoding="utf-8"), path.stem) == [], path.name


def test_a_credential_added_to_a_record_is_detected() -> None:
    assert _secret_hits(_record_text("impactguru") + "\n  password: hunter2\n")


# --- the findings register -----------------------------------------------------------------------


def test_findings_register_covers_every_gap_and_keeps_the_deferrals_open() -> None:
    text = FINDINGS.read_text(encoding="utf-8")
    register = text.split("## 8. Disposition register", 1)[1].split("\n## 9.", 1)[0]
    rows = {m.group(1): m.group(0) for m in re.finditer(r"^\| ([SP]\d+) \|.*$", register, re.M)}
    assert set(rows) == {f"S{n}" for n in range(1, 20)} | {f"P{n}" for n in range(1, 8)}
    for deferred in ("S13", "S14"):
        assert "Deferred" in rows[deferred] or "deferred" in rows[deferred]
        assert "Open" in rows[deferred] or "open" in rows[deferred]
    for open_item in ("S10", "S11", "S12", "S15", "S17"):
        assert "Open" in rows[open_item], open_item


def test_findings_v1_sections_are_preserved() -> None:
    text = FINDINGS.read_text(encoding="utf-8")
    for heading in (
        "## 1. Records and what was read",
        "## 2. Resolved findings",
        "## 3. Remaining uncertainties",
        "## 4. Schema gaps (for the schema revision)",
        "## 5. Protocol gaps and tensions",
        "## 6. Conflicts between policies and VulnScope's design (decisions for the owner)",
        "## 7. Pilot observations required by the protocol (section 9)",
    ):
        assert heading in text, heading
    assert "| R17 |" in text
    assert "| S19 |" in text.split("## 4.", 1)[1].split("## 5.", 1)[0]
