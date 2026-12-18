"""Documentation and repository-hygiene consistency checks (Phase 0).

These keep the docs, the organisation schema, its example, the scoring rubric and the
repository configuration from drifting apart. They use only the standard library (no YAML
parser): the Phase 0 documents are simple and line-oriented, and Phase 1b adds real
validation (see docs/schemas/organisation.md).
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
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
