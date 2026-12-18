"""Documentation and repository-hygiene consistency checks (Phase 0).

These keep the docs, the organisation schema, its example, the scoring rubric and the
repository configuration from drifting apart. They use only the standard library (no YAML
parser): the Phase 0 documents are simple and line-oriented, and Phase 1b adds real
validation (see docs/schemas/organisation.md).
"""

import re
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
