# VulnScope - Architecture

Status: **proposed, v0.2** (Phase 0; incorporates review feedback, see the revision history in
[PROJECT_PLAN.md](PROJECT_PLAN.md)). Details will be refined, and recorded as ADRs in
`docs/adr/`, as each phase is implemented.

## 1. Goals and constraints

**Goals**

- Turn historical, fixed vulnerabilities into reusable patterns and use them to find
  similar weaknesses in *authorised* software.
- Keep a human in control of every consequential decision.
- Stay small enough to be built and maintained by one researcher on a laptop
  (MacBook Air, 16 GB RAM).
- Direct effort toward organisations that publicly commit to, and demonstrably practise, recognising
  researchers, while keeping authorisation and report quality strictly ahead of recognition.
- Measure effectiveness: claims about the approach are backed by benchmark results against conventional tools.

**Constraints**

- No assumed local LLM; no paid service without explicit approval.
- No fine-tuning.
- No automatic testing of external targets; no automatic report submission.
- Incremental delivery, with dependencies added only when needed.

## 2. Architectural style: modular monolith

One Python distribution (`vulnscope`) with well-separated packages, not microservices.

*Why:* a single researcher, one machine, and a domain that is still being discovered.
Process boundaries would add deployment and debugging cost with no benefit. Strict
module boundaries (below) keep the option to split later.

**Dependency rule.** Dependencies point *down* this list only. A module may import
from modules below it, never above.

```
            api                        (HTTP layer; thin)
             |
    reporting   evaluation             (evaluation consumes everything below it)
             |
          findings
             |
     discovery   analysis
             |
          patterns
             |
           corpus
             |
    intel   organisations              (peers: neither imports the other)
             |
      storage   core                   (core imports nothing from the others)
```

`organisations` deliberately sits **below** `discovery`: discovery cannot import it, so a recognition
score has no path into target selection or scanning. `reporting` may import it to read an organisation's
reporting procedure. Modules in the same row do not import each other, with one exception: `storage` may
import `core`. See [ADR 0001](docs/adr/0001-modular-monolith-and-dependency-direction.md).

Rules of thumb:

- Domain modules do not import `api`.
- Domain modules talk to the database only through `storage` repositories.
- Anything that can reach a target or run a tool takes a `ScopeGuard` and uses it.
  This is enforced by construction (the guard is a required constructor argument) and
  by tests.
- Import direction is checked by `tests/test_import_direction.py` (Phase 1a). It also enforces that only
  `reporting` and `api` may import `organisations`.

## 3. System context

```
                          +---------------------------------------+
 Public advisory APIs     |               VulnScope               |    Authorised targets
 (OSV, GHSA, NVD, CWE)    |                                       |    (repos, later hosts)
        |                 |  intel -> corpus -> patterns ->       |            ^
        +---------------->|  discovery + analysis -> findings ->  |------------+
 Git hosts (clone         |  reporting                            |   only via ScopeGuard
 fix commits) ----------->|                                       |
                          |  evaluation: benchmark, metrics,      |--> report DRAFT (file)
                          |    baselines; reads corpus, patterns, |           |
                          |    discovery and analysis             |           v
                          |                                       |    human researcher
 Public policy pages      |  organisations: policy records and    |    reviews and submits
 (read by the human) -+   |    recognition scores (a reading      |    manually
                      |   |    list only; NO path to discovery,   |
                      v   |    ScopeGuard or scanning)            |
 human researcher --------|>                                      |
 (researches, curates,    |  core: ScopeGuard, audit log,         |
  verifies, decides)      |    finding state machine              |
                          +---------------------------------------+
```

Notes on the diagram:

- **Humans are inside the loops that matter.** The researcher enters and verifies organisation records, curates patterns,
  verifies findings and submits reports themselves.
- **`organisations` has inputs from the human and outputs back to the human** (explained shortlists). Its scores do not
  flow to `discovery`, `analysis` or `ScopeGuard`; the layering in section 2 makes that import impossible.
- **`evaluation` only reads** from the pipeline modules and runs them over the benchmark (public, already-fixed cases)
  under ScopeGuard (basis `public-open-source`).

Two classes of outbound network access exist and are kept apart:

1. **Public intelligence sources** (advisory APIs, git hosts for fix commits). Read-only,
   public data, polite client. Not "targets".
2. **Targets** (repositories under analysis; deployed hosts in black-box mode). Reached
   only after a ScopeGuard `allow`. For white-box, "reaching" means cloning and reading
   source locally; analysis runs on local copies.

## 4. Module responsibilities

### `core`
Foundation shared by everything; depends on nothing else in the project.

- **Settings:** typed config from environment/file. No secrets in code or logs.
- **Errors:** a small hierarchy (`VulnScopeError` -> `ScopeViolation`, `EvidenceRequired`, `HumanApprovalRequired`, ...).
- **ScopeManifest + ScopeGuard:** see section 6.
- **AuditLog:** append-only structured events (who/what/when/decision/reason).
- **Finding state machine:** the legal lifecycle and its guards (section 7).

### `intel`
Collects and normalises vulnerability intelligence.

- One `Collector` per source (OSV, GHSA, NVD, CWE) implementing a common interface.
- A normaliser to the internal `Advisory` model; alias-based de-duplication (CVE-/GHSA-/OSV ids).
- Polite HTTP: timeouts, backoff, caching, source rate limits. Idempotent ingestion.
- Output: `Advisory` records. **Never** touches targets.

### `corpus`
Builds the vulnerable-versus-fixed dataset.

- Resolves fix commits from advisories; clones narrowly into `workspace/` (git-ignored).
- Extracts parent-vs-fix diffs, hunks, files, language, metadata.
- Applies quality filters (size, unrelated changes, dependency bumps).
- Output: `VulnFixPair` records.

### `patterns`
Holds knowledge extracted from the corpus. A pattern describes **why code is vulnerable**, not **what it looks like**.

- `RootCause`: links corpus pairs to the security invariant they violated; weakness class (CWE).
- `Pattern` (see section 5.1): vulnerability **mechanism**, **security invariant**, **preconditions**, source / sink /
  sanitiser model where applicable, **missing security checks**, **framework variations**, **remediation strategies**,
  known-safe counter-examples, provenance, confidence, `status: draft | curated | rejected`. Code snippets appear only as
  linked examples, never as the definition. Validation rejects snippet-only patterns.
- `Detector`: a derived artifact (Semgrep rule, query, AI-assisted check) that *implements* a pattern's invariant. A pattern can have
  several detectors; each carries its own evaluation results.
- Proposals can come from heuristics now and AI later; **only `curated` patterns are used for discovery**, and patterns are built
  from the `dev` benchmark split only.

### `discovery`
Applies patterns to authorised code (white-box first).

- Compiles curated patterns to queries (Semgrep rules, regex, later AST/tree-sitter).
- Selects targets only from loaded scope manifests.
- Ranks matches; emits `candidate` findings with location and pattern link.
- Black-box discovery (Phase 12) is a separate, stricter adapter behind the same guard.

### `analysis`
Runs analysers and AI assistance.

- `Analyzer` interface with adapters for Semgrep, OSV-Scanner, Gitleaks, Trivy (later ZAP).
  Adapters shell out to the tool, parse its output into a normalised `RawFinding`.
- Every run is guard-checked and audited.
- `LLMProvider` interface for AI assistance: structured-output requests, prompts versioned, a fake provider for tests. **AI output is advisory** and cannot change finding state.
  - **Providers:** `FakeProvider` (tests) and `ManualProvider` (initial real provider). `ManualProvider` renders a prompt file, the researcher runs it in
    Claude Code under their existing subscription, saves the response file, and the tool validates it against the schema and records provenance.
    It makes no network calls. Claude Pro is not assumed to include API access. API-backed or local-runtime providers are added only with the researcher's explicit approval.

### `findings`
The evidence and verification workflow.

- `Finding`, `Evidence` (code excerpt + commit, data-flow trace, local reproduction, tool output, logs), `Verdict`.
- False-positive reduction (known-safe idiom suppression, dedupe, guard-absence checks, learning from rejections).
- Owns state transitions via the `core` state machine.

### `reporting`
Produces report **drafts**.

- Report model + templates, adapted to the organisation's disclosure policy.
- Pre-flight checklist (evidence, verification, scope valid, policy read, no secrets/PII).
- Output is a local file/preview. **There is intentionally no submit/send code.** A static tripwire test checks module names
  and forbidden imports (network, email, subprocess, dynamic import); it is not proof, so reviewers must also look for sending code.

### `organisations`
Recognition intelligence: whom to report to, what they promise, what they actually do, and what happened.
Research starts in Phase 0 (manual, public sources); see [docs/schemas/organisation.md](docs/schemas/organisation.md).

- `Organisation` record: official disclosure policy, recognition mechanisms (commitments), previous researcher acknowledgements (evidence),
  permitted assets, prohibited activities, reporting procedures, responsiveness evidence, blockers, and **policy verification dates**.
  Every claim carries a source URL, retrieval date and quote; unknown is distinct from zero.
- **Verification lifecycle:** `draft -> verified` (human only) `-> stale` (automatic after `max_age_days`, default 180).
- **Scoring** (`organisations.scoring`, [docs/recognition-scoring.md](docs/recognition-scoring.md)): pure, versioned functions producing four independent,
  explainable sub-scores: *explicit recognition commitment*, *evidence of actual recognition*, *authorised research opportunity*, *reporting and triage
  transparency*; plus unscored **blockers**. Each dimension reports **raw points, assessed maximum and coverage** (unknown criteria
  lower coverage, never raw). Draft/stale records are not scoreable and are flagged.
- **Shortlist builder:** gates on verified, non-stale, no blockers and an authorised-opportunity threshold; ordering uses researcher-chosen,
  recorded weights. Output is a **reading list with explanations**, not a target list.
- Outcome tracking (Phase 10): acknowledged, triaged, accepted, fixed, CVE assigned, rejected, duplicate; recognition ledger; recalibration of the rubric.
- **Boundary:** this module has no code that creates scope manifests, calls the guard, triggers discovery or contacts anyone (test-enforced).
  A human reviews policy and scope, then writes the manifest.

### `evaluation`
Measures whether the approach works. Consumes `corpus`, `patterns`, `discovery`, `analysis`.

- **Benchmark**: curated vulnerable/fixed cases (ground-truth location, CWE, quality tier, `dev`/`test` split by repository), versioned and referenced by URL + commit hash.
- **Harness**: runs detectors and baselines over the benchmark under ScopeGuard (basis `public-open-source`), records tool versions, rule hashes and config for reproducibility.
- **Metrics**: precision, recall, F1, false-positive rate, paired accuracy (flags vulnerable *and* quiet on fixed), findings per kLOC on clean code,
  top-k hit rate, review effort; Wilson confidence intervals on every proportion.
- **Cross-repository transfer**: patterns built from `dev` cases in one repository evaluated on `test` cases in *other* repositories, with leakage exclusions.
- **Baselines**: stock Semgrep rulesets; a naive snippet matcher; Semgrep with pattern-generated rules. Additional tools only with licence confirmation and approval.
- **AI evaluation** (Phase 7): no-AI vs AI-assisted conditions, with model identity recorded and a training-data contamination caveat.
- The sealed `test` split is used only for reported evaluations, never for iterating on patterns or detectors.

### `storage`
Persistence.

- PostgreSQL via SQLAlchemy 2.x; Alembic migrations; repository classes that return domain objects.
- `pgvector` only if embedding similarity is justified in Phase 4.
- Evidence blobs are stored on disk (git-ignored `evidence/`), referenced by hash from the database.

### `api`
HTTP layer over domain services (FastAPI). Thin: validation, auth, serialisation. Bound to localhost by default. No business logic here.

## 5. Core data model (conceptual)

```
Advisory --< AdvisoryAlias
Advisory --< AffectedRange --< FixReference
Advisory >-- Cwe

VulnFixPair  (Advisory, repo, vulnerable_commit, fixed_commit, diff, language,
              root_cause_notes, labelled_location, quality_tier A|B|C, split dev|test, label_provenance)
RootCause    (VulnFixPair, cwe, violated_invariant, missing_control, confidence)
Pattern      (RootCause*, mechanism, invariant, preconditions, flow_model, missing_checks,
              framework_variations, remediation_strategies, counter_examples,
              provenance, confidence, status)                             * one or more
Detector     (Pattern, kind semgrep|query|ai-assisted, artifact_hash, evaluation_results)

BenchmarkCase (VulnFixPair, version)        EvaluationRun (benchmark_version, tool_versions, rule_hashes,
                                                           metrics_with_CIs, split, created_at)

Organisation (identity, policy_sources, disclosure_policy, verification{status, verified_by, verified_on})
 |--< RecognitionMechanism (type, commitment explicit|discretionary|absent|unknown, source_url, quote)
 |--< PriorAcknowledgement (kind, url, published_on, credited_as, independent)
 |--< PermittedAsset / ProhibitedActivity (quote, source_url)
 |--< ReportingChannel, ResponsivenessEvidence, Blocker (override: human only)
 |--< ScoreSnapshot (rubric_version, four sub-scores, per-criterion contributions)  -- derived

ScopeManifest (target, basis, evidence_url, expiry, allowlists, limits)
Target        (ScopeManifest, repo/host)

Finding   (Target, Pattern?, location, state, severity_est)
 |--< Evidence (kind, content_ref, hash, captured_at)
 |--< Verdict  (human_actor, decision, rationale, at)
 |--< StateEvent (from, to, actor, at)

Organisation (contact, disclosure_policy, recognition_policy)
Report       (Finding, Organisation, draft_path, created_at)
Outcome      (Report, status, date, notes, recognition)
AuditEvent   (actor, action, target, decision, reason, at)   -- append-only
```

### 5.1 Pattern anatomy (security invariants, not snippets)

Illustrative, for a path-traversal pattern:

| Field | Example |
|---|---|
| Mechanism | Attacker-controlled path component reaches a filesystem operation without containment to an intended base directory |
| Security invariant | After normalisation, the resolved path is inside the base directory *before* any open/read/write/extract |
| Preconditions | Attacker controls the name; process can read/write the target; no chroot/sandbox; reachable from an external entry point |
| Source / sink / sanitiser | Sources: request params, archive entry names. Sinks: `open`, `send_file`, archive extract. Sanitisers: resolve-then-check-prefix; allowlist of names |
| Missing check | Containment check absent, or performed *before* normalisation (check-then-resolve) |
| Framework variations | Flask `send_file` vs Django `FileResponse` vs `tarfile.extractall` vs `zipfile`: different sources/sinks, same invariant |
| Remediation strategies | (1) resolve then verify prefix; (2) reject separators / use an ID-to-path map; (3) use the library's safe-extract filter, with trade-offs |
| Counter-examples | Path built only from a server-side constant; allowlist lookup before use |
| Examples | Linked corpus pairs (illustration and tests, not the definition) |

Provenance is first-class: every pattern links back to the advisories and commits it came from, and
every finding links to the pattern, target manifest and evidence that justify it.

## 6. Security model: authorisation first

### 6.1 Scope manifests

A **manifest** (see [`scopes/example.scope.yaml`](scopes/example.scope.yaml)) is the only way a
target enters the system. It records:

- **What**: repositories (white-box) or hosts/paths (black-box).
- **Why we may**: basis (`public-open-source`, `bug-bounty-program`, `written-permission`) plus an
  evidence URL/reference.
- **Limits**: forbidden actions, rate limit, whether active testing is allowed, **expiry date**.
- **Policy link**: `organisation_id` and `policy_verified_on` (copied from the human-verified organisation record).
  For `bug-bounty-program` and `written-permission` bases the guard denies when the policy verification is older than the
  configured maximum (default 180 days). The guard reads only the manifest; `core` never imports `organisations`.

### 6.2 ScopeGuard

```
ScopeGuard.check(target, action) -> Decision(allow | deny, reason)
```

- **Default deny.** No manifest, expired manifest, unknown target, forbidden action, or
  active action under a read-only manifest: all denied.
- Normalises before comparing (URL canonicalisation, case, trailing dots, ports).
- Black-box: re-checks scope on *every* redirect hop and resolved address (defends against
  redirect-escape and DNS-rebinding); one guarded HTTP client is the only egress path.
- Every decision, allow or deny, goes to the audit log.
- Guard is injected, never imported as a global, so tests can prove that nothing runs without it.

### 6.3 Other controls

- **No automatic submission:** `reporting` is designed to contain no sending code; a static tripwire test (module names and forbidden imports) and review enforce this.
- **No secrets in code/logs:** `.env` is git-ignored; settings redact secret values when printing.
- **Third-party code is data, not instructions:** repository contents and advisory text are untrusted
  input, especially when placed into LLM prompts (prompt injection). Prompts treat them as quoted data;
  LLM output is schema-validated and cannot invoke tools or change state.
- **Untrusted code is never executed on the host.** Any reproduction runs in an isolated
  sandbox (Phase 8). Static analysis reads files; it does not build or run them.
- **Recognition scores never grant or influence authorisation.** ScopeGuard does not read scores, `discovery` cannot import
  `organisations`, and the scoring module has no code that creates manifests, triggers scans or contacts anyone. A human
  reviews the policy and scope, then writes the manifest. Recognition is a reading-list input only and never relaxes the
  evidence or human-verification gates.
- **Organisation research is passive:** public official sources only, read by a human; no contact, no probing, no authenticated areas.
  Prior-acknowledgement entries record only publicly published handles and URLs (no profiling of individuals).
- **Sensitive data hygiene:** evidence, clones and scan output live in git-ignored directories.
  Nothing from unpublished findings is sent to external services without per-target opt-in.

## 7. Finding lifecycle

```
candidate --(evidence attached)--> evidenced --(human verdict: confirmed)--> human_verified
    |                                  |                                          |
    +--(human: dismiss)--> rejected    +--(human: dismiss)--> rejected            +--> report_drafted
                                                                                         |
                                                    (a human sends it outside the tool)  v
                                                                               submitted_by_human
                                                                                         |
                                              acknowledged -> accepted -> fixed   |  rejected | duplicate
```

Guards:

| Transition | Requires |
|---|---|
| `candidate -> evidenced` | at least one `Evidence` item with a content hash |
| `evidenced -> human_verified` | a `Verdict` by a **human actor**; AI/automated actors are rejected |
| `human_verified -> report_drafted` | valid, unexpired scope; pre-flight checklist passed |
| `report_drafted -> submitted_by_human` | a human **records** that they submitted it. The tool does not submit. |
| later states | outcome entries from the organisation |

Every transition emits a `StateEvent` and an `AuditEvent`.

## 8. Technology decisions

| Decision | Rationale | Alternatives |
|---|---|---|
| Python 3.11+ | Ecosystem for security tooling and data work | - |
| `src/` layout, `hatchling` | Prevents accidental imports from the working dir; standard packaging | setuptools, poetry |
| Pydantic (Phase 1) | Strong validation for manifests and external data | dataclasses + manual validation |
| SQLAlchemy 2 + Alembic (Phase 2) | Mature, typed, works with PostgreSQL features | raw psycopg, SQLModel |
| PostgreSQL | Relational integrity, JSONB for raw advisories, pgvector option | SQLite (too limited for later needs) |
| No database in Phase 1 | Keep the safety core dependency-free and fast to test | - |
| Shell out to scanners | Tools are standalone binaries; avoids coupling to internals | Python bindings |
| Provider-agnostic AI interface + `ManualProvider` | No API access assumed; Claude Code (existing subscription) is used by hand via prompt/response files; fake provider for tests; no surprise cost | Hard-wire one SDK |
| Patterns as invariants; detectors derived | Generalises across frameworks, enables counter-examples and measured detectors; snippet matching alone is brittle | Store code snippets / rules as the pattern |
| Dedicated `evaluation` module and sealed test split | Claims about the approach must be measurable against Semgrep and a naive baseline; prevents leakage and overfitting | Ad-hoc manual checks |
| Small curated corpus first (50-100) | Label quality matters more than volume; avoids training/evaluating on poorly understood records | Bulk ingest of all advisories |
| Organisation research in Phase 0; `organisations` below `discovery` | Recognition is a project goal; the layering makes it structurally impossible for scores to drive scanning | Organisation DB deferred to Phase 10 |
| Four separate, explainable sub-scores; human review before any manifest | Transparent and gameable-resistant; avoids an opaque single number silently choosing targets | Single composite score; automatic target selection |
| FastAPI + Next.js (later) | Typed API, OpenAPI client generation | Flask/Django |
| ruff + pytest | One fast lint/format tool; de-facto test framework | black+flake8+isort |
| Private GitHub repo | Research may contain sensitive unpublished findings | Public from start |

## 9. Testing strategy

- **Unit tests** for every important module; tests mirror `src/` layout.
- **No live network** in unit tests: recorded fixtures for advisory APIs; mocked subprocesses for tools.
- **Seeded fixtures** (tiny vulnerable and fixed repos created during the test run) to measure that
  discovery finds known weaknesses and does not flag fixed code.
- **Safety tests are first-class:** ScopeGuard table tests, illegal state transitions, the `reporting`
  submission-code tripwire (static; module names and forbidden imports), import-direction check.
- **Recognition scoring tests:** each rubric criterion adds exactly its points; caps/saturation; unknown lowers coverage but not raw points; draft and stale records
  are not scoreable; blockers exclude; monotonicity; and a guardrail test that `organisations.scoring` contains no manifest-creation, guard-widening or discovery code.
- **Pattern validation tests:** patterns lacking mechanism, invariant, remediation, provenance or counter-examples are rejected; patterns cannot cite `test`-split cases.
- **Evaluation tests:** metric functions on synthetic confusion matrices (including zero denominators), confidence intervals, split determinism,
  no repository in both splits, reproducible harness runs on tiny seeded fixture repos.
- **AI tests:** fake provider for determinism; manual-provider response validation including malformed and adversarial (prompt-injected) content.
- `integration` marker for tests needing PostgreSQL or installed scanners; skipped by default.
- Targets for CI: `ruff check`, `ruff format --check`, `pytest` on every push.

## 10. Operational notes

- Runs locally on macOS; light on memory by design (no local model required).
- Long-running tasks (ingestion, cloning) are plain CLI commands first; a job queue is added only if needed.
- Runtime state lives in git-ignored `data/`, `workspace/`, `evidence/`.

## 11. Open questions

See "Open decisions" in [PROJECT_PLAN.md](PROJECT_PLAN.md): pilot organisation list, rubric weights and thresholds, licence,
AI provider beyond the manual workflow (approval required), first ecosystem, container runtime, git library, extra baseline tools.
