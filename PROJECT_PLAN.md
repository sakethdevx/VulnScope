# VulnScope - Project Plan

The project is built in small phases. **Each phase ends with a review**; the next
phase does not start until the previous one is accepted. Each phase lists its
deliverables, the dependencies it introduces (and *only* those), and exit criteria.

Conventions: **Tests** means unit tests are part of the deliverable, not a follow-up.
**Human gate** marks a point where a person must decide.

## Revision history

| Version | Change |
|---|---|
| 0.1 | Initial plan (Phases 0-12). |
| 0.2 | Review feedback incorporated: (1) organisation/recognition research starts in Phase 0; (2) patterns capture security invariants, not snippets; (3) dedicated evaluation framework with benchmark and Semgrep baseline; (4) AI evaluation, manual Claude Code workflow, no paid API without approval; (5) corpus starts at 50-100 curated pairs; (6) transparent recognition scoring that never selects targets. Phase numbers are unchanged; Phases 1 and 5 gained sub-phases (1a/1b, 5a/5b). |
| 0.2.1 | Phase 0 audit cleanup (documentation and foundation only; no roadmap change): standalone research protocol and record template; consistent tri-state YAML convention (`true`/`false`/`unknown`) with Phase 1b validation requirements; schema/example alignment; rubric v0.1 (bounty criterion A6, normalisation by raw/assessed maximum/coverage, C4 defined); anchored `.gitignore`; `SECURITY.md`; ADR 0001; strengthened submission tripwire test; documentation-consistency tests. |

## Project priorities (in order)

1. **Safety and authorisation** - nothing touches a target without an explicit, unexpired scope.
2. **Valid, evidence-based, human-verified findings** - quality over quantity.
3. **Legitimate recognition** - reports go to organisations that publicly commit to, and demonstrably practise,
   acknowledging researchers. Recognition informs *which organisations to research first*; it never overrides 1 or 2.
4. **Measured effectiveness** - claims about the approach are backed by benchmark results, not impressions.

---

## Phase 0 - Documentation, foundation and organisation research  *(current)*

**Goal:** a reviewed plan, a skeleton that imports/lints/tests cleanly, and the start of recognition intelligence.

Foundation (done):
- README, PROJECT_PLAN, ARCHITECTURE, CONTRIBUTING, `.gitignore`, `.editorconfig`, `pyproject.toml`
- Package skeleton with documented empty modules; example scope manifest; smoke and documentation-consistency tests
- `SECURITY.md` (contact still to be provided by the maintainer), ADR 0001 (modular monolith and dependency direction)
- Git repository and private GitHub repository

Recognition intelligence (new in 0.2):
- **Preliminary organisation schema** - [`docs/schemas/organisation.md`](docs/schemas/organisation.md) and
  [`example.organisation.yaml`](docs/schemas/example.organisation.yaml). Records: official disclosure policy,
  recognition mechanisms, previous researcher acknowledgements, permitted assets, prohibited activities,
  reporting procedures, policy verification dates.
- **Recognition scoring rubric v0.1** - [`docs/recognition-scoring.md`](docs/recognition-scoring.md): four separate
  dimensions (explicit commitment, evidence of actual recognition, authorised opportunity, reporting/triage
  transparency), blockers, and a shortlist procedure that requires human review.
- **Manual research protocol** - [`docs/organisation-research-protocol.md`](docs/organisation-research-protocol.md): acceptable sources,
  step-by-step procedure, source-conflict handling, evidence recording, verification rules and a review checklist. Public official sources
  only, every claim sourced and quoted, unknown != zero, no contact with organisations, no testing. Records and the blank template live in
  [`research/organisations/`](research/organisations/README.md) (no records yet).
- **Pilot:** research **5-10 organisations** by hand with the researcher, to test whether the schema captures
  what matters and whether the rubric matches the researcher's judgement. *The researcher chooses the list; no
  organisation data is invented or guessed.*

**Dependencies:** none at runtime. Dev: pytest, pytest-cov, ruff.
**Human gate:** the researcher verifies each pilot record by reading the policy end to end.
**Exit:** `pytest` and `ruff` pass on a clean clone; plan, schema and rubric approved; pilot records reviewed and
the schema/rubric revised from what the pilot taught us.

---

## Phase 1 - Safety core and organisation records

Split into two reviewable sub-phases. Both are pure Python with no database.

### Phase 1a - Core: configuration, authorisation, audit, state machine

**Goal:** the safety foundation, built before anything that touches a target.

- Settings loading (environment + optional file), no secrets in code
- Domain errors (`ScopeViolation`, `AuthorisationExpired`, `EvidenceRequired`, `HumanApprovalRequired`, ...)
- **Scope manifest** model + parser + validation (schema previewed in `scopes/`), including `organisation_id` and
  `policy_verified_on`
- **ScopeGuard**: `check(target, action)` returns allow/deny with reason; default deny; honours expiry, allowlists,
  `forbidden_actions`, rate limits, and a maximum policy age (default 180 days) for bounty/permission bases
- **Audit log**: append-only, structured (JSON lines to start), records every decision
- **Finding state machine**: `candidate -> evidenced -> human_verified -> report_drafted -> submitted_by_human -> acknowledged | accepted | fixed | rejected | duplicate`, with guards (evidence required, human actor required)
- Import-direction test enforcing the dependency rule
- CI (GitHub Actions: ruff + pytest)
- **Tests:** exhaustive ScopeGuard table tests (expired, wrong host, wrong repo, forbidden action, missing manifest, stale policy); illegal state transitions

**Dependencies introduced:** `pydantic`, `pyyaml`.
**Human gate:** review manifest schema and state machine before anything depends on them.

### Phase 1b - Organisation records and recognition scoring

**Goal:** make the Phase 0 research machine-checkable and the scoring reproducible.

- Pydantic models and YAML loader/validator for organisation records (from the reviewed Phase 0 schema), implementing the
  validation requirements in [`docs/schemas/organisation.md`](docs/schemas/organisation.md): strict tri-state (`true`/`false`/`unknown`),
  a YAML loader that rejects `yes`/`no`/`on`/`off`, closed enums, cross-field rules
- Staleness computation (`verified` -> `stale` after `max_age_days`); only human actors may verify
- **Scoring engine** (`organisations.scoring`): pure functions implementing the rubric; versioned; returns
  per-criterion contributions with source URLs and quotes, "unknown" distinct from zero, blockers separate
- **Shortlist builder:** gates (verified, not stale, no blockers, authorised-opportunity threshold), user-chosen
  weights stored with each run, output is a *reading list with explanations*
- **Tests:** each criterion adds exactly its points; caps and saturation; unknown reduces coverage but not raw points; the documented
  normalisation example holds; dimension maxima sum to 100; draft/stale records are not scoreable and are flagged; blockers exclude; monotonicity property test; **guardrail test: the scoring module has no code
  path that creates manifests, calls ScopeGuard to widen scope, or triggers discovery**

**Dependencies introduced:** none beyond Phase 1a.
**Human gate:** the researcher confirms the rubric output on the pilot organisations matches their judgement.
**Exit:** pilot records validate, score reproducibly and explain every point; no automated target selection exists.

---

## Phase 2 - Advisory intelligence ingestion + persistence

**Goal:** reliably collect and normalise public advisory data, and persist organisation records.

- Internal `Advisory` schema (id, aliases, summary, CWE list, affected ranges, fix references, severity, source, timestamps)
- Collectors: **OSV** first (best structured data, fix commits in `affected.ranges`), then **GHSA**, **CWE**, then **NVD**
- Credits/acknowledgement fields in advisories are retained: they feed organisation "evidence of actual recognition" (human-confirmed, never auto-written into verified records)
- Deduplication across sources via aliases (CVE <-> GHSA <-> OSV id)
- Polite HTTP client (timeouts, retries with backoff, caching, respect rate limits and NVD API-key terms)
- PostgreSQL schema + migrations; repositories for advisories **and organisation records**
- **Tests:** recorded fixture responses (no live network in unit tests); normaliser tests; dedup tests; organisation persistence round-trips

**Dependencies introduced:** `httpx`, `sqlalchemy` (2.x), `alembic`, `psycopg`; PostgreSQL (recommend Homebrew `postgresql@17` or a Docker container).
**Note:** collectors talk to public advisory APIs only, not to scan targets.
**Exit:** can ingest a chosen ecosystem slice idempotently and query it.

---

## Phase 3 - Vulnerable-versus-fixed corpus and benchmark seed

**Goal:** a **small, high-quality, well-understood** set of vulnerable/fixed pairs that doubles as the benchmark seed.
Quality over quantity: **start with 50-100 pairs**, evaluate data quality, and only then decide whether to expand.

- Resolve fix commits (OSV ranges, GHSA references, NVD patch references)
- Shallow/partial clone into the git-ignored `workspace/`; extract parent-vs-fix diff
- **Curation rubric - a pair is admitted only if:**
  - an advisory with a CWE exists and the fix commit is **focused** (one concern; not a refactor, merge or dependency bump)
  - the curator can explain the root cause **in their own words** (recorded in the pair's notes)
  - the vulnerable location is labelled (file/function/line range) as ground truth, with provenance of the label
  - the fixed version is verified to remove the weakness (not merely change nearby code)
  - licence permits storing short excerpts; the repository is referenced by URL + commit hash, never mirrored
  - a quality tier is assigned (`A` fully understood and reproducible, `B` understood, `C` excluded from the benchmark)
- **Splits:** `dev` (used to build patterns) and `test` (sealed, never used to build patterns), assigned at
  creation; the split is by **repository/project**, not by commit, to prevent leakage
- Audit sample (e.g. 20% re-reviewed after a cooling-off period) to estimate label error before expanding
- Language: one ecosystem first (decision pending; Python is the lean)
- **Tests:** diff extraction against local fixture repos built during the test run; split-assignment determinism and no
  repository appearing in both splits; curation-rubric validation rejects incomplete pairs

**Dependencies introduced:** `GitPython` or plain `git` subprocess (ADR), `unidiff`.
**Human gate:** the researcher reviews the curation of every admitted pair; expansion requires an explicit decision based on the audit.
**Exit:** 50-100 curated pairs with documented root causes and a measured label-error rate.

---

## Phase 4 - Root causes, security invariants and the pattern database

**Goal:** patterns express **why code is vulnerable**, not **what it looks like**. A code snippet alone is never a pattern.

A `Pattern` must contain:
- **Vulnerability mechanism** - the causal story (e.g. "untrusted input reaches a filesystem path without containment")
- **Security invariant** - the property that must hold, stated positively (e.g. "a resolved path must remain inside the base directory before any file operation")
- **Preconditions** - what must be true for exploitability (attacker control, configuration, version, platform, reachability)
- **Source / sink / sanitiser / propagator model** where a data-flow framing applies (otherwise a documented control-flow or state-based framing, e.g. missing authorisation check)
- **Missing security checks** - the control whose absence breaks the invariant, and how to recognise a *present* control
- **Framework and API variations** - how the same mechanism appears across frameworks/libraries/languages (different sources, sinks and sanitisers)
- **Remediation strategies** - ranked fix approaches with trade-offs, drawn from real fixes in the corpus
- **Known-safe idioms and counter-examples** - what looks similar but is not vulnerable (feeds false-positive reduction)
- **Examples** - linked vulnerable/fixed corpus pairs, used as illustration and tests, **not** as the definition
- **Provenance and confidence** - the advisories/commits it was derived from, limits of generalisation, status (`draft | curated | rejected`)

**Detectors are derived artifacts**, separate from the pattern: a Semgrep rule, query or AI-assisted check *implements* a
pattern's invariant and is tracked with its own evaluation results. One pattern may have several detectors of different
precision.

- `RootCause` records link corpus pairs to the invariant they violated
- Heuristic classification first (CWE + diff shape); AI-assisted proposals (Phase 7) plug into the same schema
- CLI for a curator to review, edit and approve patterns
- **Human gate:** a pattern is used for discovery only once `curated`; patterns are built from `dev` split only
- **Tests:** schema validation **rejects** patterns lacking mechanism, invariant, remediation, provenance or any counter-example (so snippet-only patterns cannot exist); status transitions; linking; test-split leakage check

**Dependencies introduced:** none expected. `pgvector` only if the evaluation framework later shows embedding similarity helps.
**Exit:** roughly 10-30 curated patterns for the first language/CWE families, each with invariant, preconditions and counter-examples.

---

## Phase 5 - Static analysis integration and the evaluation framework

### Phase 5a - Static-analysis integration

**Goal:** run established analysers under ScopeGuard and normalise their output.

- Analyser interface: `run(target, ruleset) -> list[RawFinding]`; common SARIF-like model
- Adapters: **Semgrep** (stock rulesets and rules generated from curated patterns), **OSV-Scanner**, **Gitleaks**, **Trivy**
- Every run is guard-checked and audit-logged; analysers run locally on cloned code
- **Tests:** parse recorded tool output fixtures; adapter tests with the tool mocked; one optional `integration` test per installed tool

**Dependencies introduced (install when this sub-phase starts, via Homebrew):** `semgrep`, `osv-scanner`, `gitleaks`, `trivy`.

### Phase 5b - Evaluation framework (benchmark, metrics, baselines)

**Goal:** know, with numbers, whether the pattern-based approach beats conventional static analysis.

- **Benchmark** (from Phase 3): each case = vulnerable commit, fixed commit, labelled vulnerable location, CWE, split, quality tier. Negative examples: the **fixed versions** plus sampled non-vulnerable code from the same repositories (for noise/false-positive measurement).
- **Metrics:** precision, recall, F1, **false-positive rate**, paired accuracy (flags the vulnerable version *and* stays quiet on the fixed one), findings per kLOC on clean code, top-k hit rate, analyst effort (findings to review per true positive). Confidence intervals (Wilson) are reported with every figure: 50-100 cases is a small sample and results are presented with that caution.
- **Cross-repository pattern transfer:** a pattern built from `dev` cases in repository A is run against `test` cases in *different* repositories; report transfer rate per pattern/CWE. Leakage controls: same repository, same advisory and near-duplicate fixes are excluded.
- **Baselines:** (1) Semgrep with stock community rulesets and no custom rules; (2) a naive snippet/regex matcher built from the same examples (shows what invariant-based patterns add over snippets); (3) Semgrep with rules generated from curated patterns. Other tools (e.g. CodeQL) only if licensing for the research use is confirmed and the researcher approves.
- **Reproducibility:** every run records tool versions, rule hashes, benchmark version, and config; results stored and diffable. Test split touched only for reported evaluations, not for iteration.
- **Tests:** metric functions on synthetic confusion matrices and edge cases (zero denominators); split/leakage checks; deterministic harness runs against tiny seeded fixture repos

**Dependencies introduced:** none beyond 5a (statistics implemented directly).
**Exit:** a reproducible report: our approach vs. baselines on the benchmark with confidence intervals; honest statement of where it does *not* help.

---

## Phase 6 - Cross-repository pattern discovery

**Goal:** answer "does this known weakness appear elsewhere?"

- Curated pattern -> detector compilation (Semgrep/regex/AST) guided by the pattern's invariant and framework variations
- Target selection **only** from the researcher's authorised list (scope manifests); no internet-wide hunting. Recognition scores may order the researcher's *reading list* but are never consulted by discovery or the guard
- Rank candidates (pattern confidence, reachability hints, code context, preconditions satisfied?)
- Produce `candidate` findings with location and pattern link
- **Evaluation:** cross-repository transfer metrics (Phase 5b harness) reported on the sealed `test` split before any use on live authorised targets
- **Tests:** seeded vulnerable fixture repos that must match; fixed variants that must not; framework-variation cases

**Dependencies introduced:** possibly `tree-sitter` for language-aware matching, only if Semgrep alone proves insufficient (decided from Phase 5b evidence).
**Exit:** reproducible discovery run with measured precision and transfer on the benchmark.

---

## Phase 7 - AI-assisted analysis and AI evaluation

**Goal:** use LLMs to accelerate analysis while keeping them non-authoritative, and **measure whether they help**.

- `LLMProvider` interface (`complete(prompt, schema) -> structured result`), provider-independent, with a **fake provider for tests**
- **Manual provider (the initial real provider):** the tool renders a versioned prompt to a file in `workspace/prompts/`; the
  researcher runs it in **Claude Code under their existing subscription** (or any other assistant), saves the structured
  response to a file; the tool validates it against the schema and records provenance (prompt version, model as reported,
  date, human). **No API calls, no paid integration.** Claude Pro is not assumed to include API access.
- **Paid API / local runtime providers** are *not* implemented without the researcher's explicit approval (decision below).
- Prompted tasks: root-cause and invariant drafting from diff + advisory, candidate triage ("is a guard present / is it reachable?"), explanations
- Structured outputs validated against schemas; prompts versioned; inputs/outputs logged
- Repository and advisory text are untrusted data in prompts (prompt-injection aware); nothing from unpublished findings
  leaves the machine without per-target opt-in
- **AI evaluation:** compare conditions on the benchmark - (a) no AI, (b) AI-assisted triage, (c) AI-proposed patterns vs human-written -
  on precision, recall, false-positive rate, review effort and human minutes spent. Record model identity and date. **Contamination caveat:**
  public, already-fixed vulnerabilities may appear in a model's training data; prefer fixes published after the model's training cutoff, report
  results separately, and do not over-claim. Manual experiments are small and are reported as such.
- **Tests:** deterministic via fake provider; prompt rendering snapshot tests; schema validation of malformed or adversarial model output; manual-provider import/validation round-trip

**Human gate:** any proposal to add a paid API or local runtime requires the researcher's explicit approval, with a cost/benefit note.
**Exit:** evidence on whether AI assistance measurably helps, without ever changing finding state on its own.

---

## Phase 8 - Evidence and verification

**Goal:** make "evidence-based, human-verified" real.

- `Evidence` types: code excerpt with commit hash, data-flow trace, local reproduction, tool output, logs
- Local-only reproduction harness for white-box findings (isolated container/venv; never against a live third-party system)
- False-positive reduction: known-safe idioms and counter-examples from patterns, dedupe, guard-absence proof, learning from `rejected` outcomes; each rule evaluated on the benchmark (Phase 5b) so it demonstrably reduces false positives without hurting recall
- Verification workflow: reviewer records verdict and rationale (human actor required by the state machine)
- **Tests:** evidence-required guards; FP suppression rules; verdict audit trail

**Dependencies introduced:** container runtime for sandboxed reproduction (Docker/Colima/OrbStack - decide then).
**Exit:** a finding reaches `human_verified` only with evidence and a recorded human verdict.

---

## Phase 9 - Report generation

**Goal:** professional, accurate drafts that follow each organisation's policy.

- Report model: title, summary, affected versions, CWE/CVSS (researcher-confirmed), root cause and violated invariant, reproduction steps, impact, suggested fix (from pattern remediation strategies), timeline, references
- Templates (Markdown first) adapted to the organisation record's reporting procedure, required fields, and disclosure window
- Pre-flight checklist (evidence present, verified, scope valid, **organisation policy record verified and not stale**, no secrets/PII)
- **No submission.** Output is a file/preview the human sends themselves
- **Tests:** golden-file rendering; checklist failures block drafting

**Dependencies introduced:** `jinja2`.
**Exit:** a verified finding yields a report a researcher would be comfortable sending.

---

## Phase 10 - Outcome tracking and recognition ledger

**Goal:** know *what happened* after a report, and learn from it. (Organisation records and scoring already exist from Phases 0-2.)

- `Report outcome` tracking: submitted (by human), acknowledged, triaged, accepted, fixed, CVE assigned, rejected, duplicate; dates and notes
- **Recognition ledger:** links outcomes to the actual recognition received (advisory credit, hall of fame entry, CVE credit, ...) with URLs
- Outcomes feed back as `prior_acknowledgements` evidence and **recalibrate the scoring rubric** (new `rubric_version`; predicted vs actual recognition)
- Policy-change monitoring: re-verification reminders when records go stale; optional hash comparison of the public policy page by explicit human request
- **Tests:** repository tests; outcome transitions; recalibration is versioned and reproducible

**Exit:** full lifecycle tracked from candidate to recognition, and the rubric validated against real outcomes.

---

## Phase 11 - API and frontend

**Goal:** a usable interface once the domain logic is stable.

- FastAPI endpoints over existing domain services (thin; no business logic in routes)
- AuthN/AuthZ for the single-researcher case first; localhost-bound by default
- Next.js dashboard: advisories, patterns, benchmark results, candidates, verification queue, reports, organisation profiles with score explanations and policy-review workflow
- OpenAPI-generated client types
- **Tests:** API tests with TestClient; frontend component and e2e tests

**Dependencies introduced:** `fastapi`, `uvicorn`; Node.js, Next.js, React, TypeScript.
**Exit:** the researcher can run the whole workflow from the UI.

---

## Phase 12 - Authorised black-box mode

**Goal:** carefully gated testing of deployed applications.

- Black-box manifests require: explicit host/path allowlist, evidence of programme or written permission (linked to a verified, non-stale organisation record), rate limits, expiry
- All network egress to targets goes through one guarded client; DNS/redirect re-checked against scope on every hop
- OWASP ZAP integration (passive first; active scans only if the manifest explicitly allows)
- Kill switch, request logging, dry-run mode that prints what *would* be sent
- **Human gate:** independent review of the guard and egress code before first use against any real target
- **Tests:** local test servers only; redirect-escape, DNS-rebinding and out-of-scope request tests

**Dependencies introduced:** OWASP ZAP (Docker image or Homebrew cask), `python-owasp-zap-v2.4` or REST calls.
**Exit:** demonstrated, adversarially tested, that out-of-scope requests cannot be sent.

---

## Cross-cutting work (every phase)

- Unit tests for every important module; CI from Phase 1a
- Docs updated in the same change as the code
- ADRs in `docs/adr/` for non-obvious choices
- Dependency additions justified in the PR that introduces them
- **Benchmark discipline:** the sealed `test` split is used only for reported evaluations
- **No automatic selection:** scores and rankings inform humans; they never trigger scanning, cloning of targets, contact, or reporting

## Open decisions

| Decision | Needed by | Options |
|---|---|---|
| Pilot organisation list (5-10) | Phase 0 | Researcher chooses; suggestion: mix of open-source projects with `SECURITY.md` + GHSA credits and organisations with public VDPs |
| Rubric weights / shortlist threshold | Phase 1b | Defaults in `docs/recognition-scoring.md`; revise after pilot |
| License | before making the repo public | MIT / Apache-2.0 / AGPL / proprietary. Repo is **private** and unlicensed for now |
| AI provider beyond the manual workflow | Phase 7 | Stay manual (Claude Code, no cost) / Claude API (paid) / local runtime. **Needs approval** |
| First language/ecosystem for the corpus | Phase 3 | Python (PyPI) leaning; JavaScript (npm) has the most advisories |
| Container runtime | Phase 8 | Docker Desktop / Colima / OrbStack |
| Git library | Phase 3 | GitPython vs `git` subprocess |
| Extra baseline tools (e.g. CodeQL) | Phase 5b | Only after confirming licence terms for research use |

## Risks

| Risk | Mitigation |
|---|---|
| Scope creep into "scanner for everything" | Strict phases; review gates |
| Accidental testing of unauthorised targets | Default-deny ScopeGuard first; black-box last; scores never consulted by the guard |
| **Recognition-seeking distorts research** (report farming, low-quality or out-of-scope reports) | Evidence + human verification gates apply regardless of score; no volume metrics; recognition is a *reading-list* input only |
| **Stale or misread organisation policies** | Source quotes mandatory; human verification date; automatic staleness (180 days); stale records score zero; guard checks policy age |
| **Rubric measures what is easy, not what matters** | Pilot calibration; versioned rubric; recalibration against actual outcomes in Phase 10; sub-scores shown, not one opaque number |
| Noisy, low-quality findings erode trust with maintainers | Evidence, human verification, FP reduction measured on the benchmark |
| **Benchmark overfitting / leakage** | Sealed test split, split by repository, leakage tests, test split used only for reporting |
| **Small benchmark (50-100) gives noisy results** | Confidence intervals; cautious claims; expand only after quality audit |
| **Label errors in curated pairs** | Curation rubric, own-words root cause, cooling-off re-review, audit sample |
| **LLM training-data contamination** inflates AI results | Prefer post-cutoff fixes; report separately; do not over-claim |
| LLM hallucinated vulnerabilities | AI advisory only; schema-validated; evidence must be reproducible |
| 16 GB RAM limits local models | AI behind an interface; manual provider; no local LLM assumed |
| Privacy of researchers named in public acknowledgements | Record only publicly published handles and URLs; no profiling |
| Advisory data licensing/rate limits | Cache, respect terms, attribute sources |
| Handling sensitive unpublished findings | Git-ignored evidence dir, private repo, no third-party upload without opt-in |
