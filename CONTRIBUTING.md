# Contributing to VulnScope

These conventions keep the codebase maintainable and, above all, **safe**. They apply to
every change, including those written with AI assistance.

## 1. Non-negotiable rules

1. **Authorisation first.** Code that can reach a target (clone, scan, probe) must take a
   `ScopeGuard` and check it. No exceptions, no global bypass flags.
2. **No automatic external testing.** Tests and examples must never contact third-party sites or
   endpoints. Use local fixtures and local test servers.
3. **No automatic report submission.** Nothing in `reporting` (or elsewhere) may send a report. The tripwire test in `tests/test_package.py` helps, but it is not proof; reviewers must check.
4. **Evidence and human verification.** Do not add shortcuts around the finding state machine.
5. **No secrets or real findings in git.** No API keys, tokens, real scope manifests, evidence
   files, cloned third-party code, or unpublished vulnerability details. Check `git status` before committing.
6. **No new paid services or heavy dependencies without discussion.** Justify every new dependency in the PR.
7. **Treat repository and advisory content as untrusted input**, especially when it goes into LLM prompts.
8. **Recognition never drives targeting.** Organisation scores may order a human's reading list; they must not
   feed discovery, ScopeGuard or any automatic action. Organisation research is passive (public official sources, no contact),
   every claim is sourced, and only a human may mark a record `verified`.
9. **Patterns state invariants, not snippets,** and benchmark `test`-split cases are never used to build or tune patterns.

## 2. Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check .
```

## 3. Project layout

New code goes in the module whose responsibility it matches (see [ARCHITECTURE.md](ARCHITECTURE.md)).
Respect the dependency direction: a module may import only from modules *below* it. If you need
to import upward, the design is wrong; raise it instead.

Tests mirror the source tree: `src/vulnscope/core/scope.py` -> `tests/core/test_scope.py`.

## 4. Code style

- **Python 3.11+**, fully **type-annotated** public functions and methods.
- Formatting and linting by **ruff** (line length 100). Run `ruff format .` and `ruff check . --fix`.
- Naming: `snake_case` functions/variables, `PascalCase` classes, `UPPER_CASE` constants.
- Use `pathlib` for paths; `logging` (never `print`) in library code; no bare `except:`.
- Prefer small, pure functions and explicit dependencies (pass collaborators in; avoid module-level state).
- Subprocess: pass argument **lists**, never `shell=True`; never interpolate untrusted strings into commands;
  set timeouts. Treat anything from a repository (file names, branch names, commit messages) as hostile.
- Parse external data (advisories, tool output, LLM output) into validated models at the boundary.
- Keep it simple. Do not add abstraction for hypothetical future needs.

### Docs and comments

- Every module has a docstring stating its responsibility and boundary.
- Public classes/functions have docstrings explaining *what* and *why*, including failure modes.
- Comments explain *why*, not *what*. Update docs in the same change as the code.

## 5. Testing

- **Every important module ships with unit tests** in the same PR. Bug fixes start with a failing test.
- Test behaviour, including failure paths. For safety code (ScopeGuard, state machine) use exhaustive
  table-driven tests: allowed cases *and* every denial reason.
- **No live network.** Use recorded fixtures (`tests/fixtures/`) and mocks. Tests that need PostgreSQL or an
  installed scanner are marked `@pytest.mark.integration`.
- Tests must be deterministic and independent; use `tmp_path` for files.
- Test data must be synthetic or from public, already-fixed vulnerabilities. Never commit unpublished findings.
- Run the full suite before pushing: `pytest`.

## 6. Git workflow

- `main` is always green and releasable. Work on short-lived branches:
  `feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `chore/<topic>`.
- Open a pull request even when working solo, so each phase has a reviewable diff.
- Keep PRs focused (one concern) and small enough to review.

### Commit messages

[Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <imperative summary, <= 72 chars>

<optional body: what and why, not how>
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`, `build`.
Scope: a module name, e.g. `feat(core): add ScopeGuard default-deny check`.

### Pull request checklist

- [ ] Tests added/updated and passing
- [ ] `ruff check` and `ruff format --check` clean
- [ ] Docs updated (README / ARCHITECTURE / PROJECT_PLAN where relevant)
- [ ] No secrets, real manifests, evidence or third-party code committed
- [ ] Any new dependency justified (why, alternatives, licence, maintenance)
- [ ] Anything that touches a target goes through `ScopeGuard` and is audit-logged
- [ ] No bypass of evidence/human-verification rules

## 7. Dependencies

Add dependencies only when the phase that needs them begins ([PROJECT_PLAN.md](PROJECT_PLAN.md)).
In the PR describe: why it is needed, alternatives considered, licence, maintenance health, and
whether it needs network access or native code. Pin lower bounds in `pyproject.toml`.

## 8. Architecture decisions

Non-obvious choices get a short ADR in `docs/adr/NNNN-title.md` (context, decision, consequences).
Changing a rule in section 1 requires an explicit ADR and review.

## 9. Responsible research and disclosure

- Only analyse software you are authorised to analyse; record the basis in a scope manifest.
- Do not publish exploit details before the organisation has had reasonable time to fix, per their policy.
- Keep reports accurate, polite and evidence-based. Do not overstate severity. Do not report unverified findings.
- If you find a vulnerability in VulnScope itself, follow [SECURITY.md](SECURITY.md) and do not open a public issue. (The private contact there is still to be provided by the maintainer.)

## 10. Working with AI assistance (e.g. Claude Code)

AI-assisted changes follow the same rules and the same review. The author remains responsible for
verifying correctness and safety. AI-written code must not weaken any guardrail in section 1.
