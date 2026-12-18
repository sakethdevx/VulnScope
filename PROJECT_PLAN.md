# VulnScope - Project Plan

The project is built in small phases. **Each phase ends with a review**; the next
phase does not start until the previous one is accepted. Each phase lists its
deliverables, the dependencies it introduces (and *only* those), and exit criteria.

Conventions used below: **Tests** means unit tests are part of the deliverable, not a
follow-up. **Human gate** marks a point where a person must decide.

---

## Phase 0 - Documentation and foundation  *(current)*

**Goal:** a reviewed plan and a skeleton that imports, lints and tests cleanly.

- README, PROJECT_PLAN, ARCHITECTURE, CONTRIBUTING, `.gitignore`, `.editorconfig`
- `pyproject.toml` with dev tooling only (pytest, pytest-cov, ruff)
- Package skeleton (`src/vulnscope/<module>/`) with documented, empty modules
- Example scope manifest (schema preview)
- Smoke tests that guard the module map and the "no report submission" rule
- Git repository and private GitHub repository

**Dependencies:** none at runtime. Dev: pytest, pytest-cov, ruff.
**Exit:** `pytest` and `ruff` pass on a clean clone; plan and architecture approved.

---

## Phase 1 - Core: configuration, authorisation, audit, state machine

**Goal:** the safety foundation, built before anything that touches a target.

- Settings loading (environment + optional file), no secrets in code
- Domain errors (`ScopeViolation`, `AuthorisationExpired`, `EvidenceRequired`, ...)
- **Scope manifest** model + parser + validation (the schema previewed in `scopes/`)
- **ScopeGuard**: `check(target, action)` returns allow/deny with reason; default deny; honours expiry, allowlists, `forbidden_actions`, rate limits
- **Audit log**: append-only, structured (JSON lines to start), records every decision
- **Finding state machine**: `candidate -> evidenced -> human_verified -> report_drafted -> submitted_by_human -> acknowledged | accepted | fixed | rejected | duplicate`, with guards (evidence required, human actor required)
- **Tests:** exhaustive ScopeGuard table tests (expired, wrong host, wrong repo, forbidden action, missing manifest); illegal state transitions

**Dependencies introduced:** `pydantic` (validation), `pyyaml` (manifests).
**No database yet.**
**Human gate:** review the manifest schema and the state machine before anything depends on them.
**Exit:** guard and state machine fully tested; no code path reaches a target without passing the guard.

---

## Phase 2 - Advisory intelligence ingestion + persistence

**Goal:** reliably collect and normalise public advisory data.

- Internal `Advisory` schema (id, aliases, summary, CWE list, affected ranges, fix references, severity, source, timestamps)
- Collectors: **OSV** first (best structured data, fix commits in `affected.ranges`), then **GHSA**, **CWE**, then **NVD**
- Deduplication across sources via aliases (CVE <-> GHSA <-> OSV id)
- Polite HTTP client (timeouts, retries with backoff, caching, respect rate limits and NVD API-key terms)
- PostgreSQL schema + migrations; repository classes
- **Tests:** recorded fixture responses (no live network in unit tests); normaliser tests; dedup tests

**Dependencies introduced:** `httpx`, `sqlalchemy` (2.x), `alembic`, `psycopg`; PostgreSQL itself (recommend Homebrew `postgresql@17` or a Docker container).
**Note:** these collectors talk to public advisory APIs only, not to scan targets.
**Exit:** can ingest a chosen ecosystem slice (e.g. PyPI advisories) idempotently and query it.

---

## Phase 3 - Vulnerable-versus-fixed corpus

**Goal:** for each advisory with a fix commit, hold the vulnerable and fixed code.

- Resolve fix commits (from OSV ranges, GHSA references, NVD patch references)
- Shallow/partial clone into the git-ignored `workspace/`; extract parent-vs-fix diff
- Store diff hunks, touched files, language, and commit metadata
- Quality filters: skip huge/unrelated commits (e.g. diffs touching >N files, merges, dependency bumps)
- Clone only repos referenced by public advisories; honour size limits
- **Tests:** diff extraction against small local fixture repos built in the test run

**Dependencies introduced:** `GitPython` or plain `git` subprocess (decision recorded in an ADR), `unidiff`.
**Exit:** corpus of >= several hundred high-quality vulnerable/fixed pairs for one language.

---

## Phase 4 - Root causes and the pattern database

**Goal:** turn diffs into reusable, human-curated patterns.

- `RootCause` record: CWE, vulnerable construct, missing check / unsafe API, the fix idiom, source -> sink description, confidence
- `Pattern` record: language, description, detection hints, linked examples (corpus pairs), status (`draft | curated | rejected`)
- Heuristic classification first (CWE + diff shape); AI-assisted proposals come in Phase 7 and plug into this schema
- CLI for a curator to review, edit and approve patterns
- **Human gate:** a pattern is only used for discovery once `curated`.
- **Tests:** schema, status transitions, linking to corpus

**Dependencies introduced:** none expected. `pgvector` only if embedding-based pattern similarity proves necessary - evaluate here, add only with evidence it helps.
**Exit:** 20-50 curated patterns for the first target language/CWE family.

---

## Phase 5 - Static-analysis integration

**Goal:** run established analysers under ScopeGuard and normalise their output.

- Analyser interface: `run(target, ruleset) -> list[RawFinding]`; common SARIF-like model
- Adapters: **Semgrep** (including rules generated from curated patterns), **OSV-Scanner** (dependency vulns), **Gitleaks** (secrets), **Trivy** (deps/config)
- Every run is guard-checked and audit-logged; analysers run locally on already-cloned code
- **Tests:** parse recorded tool output fixtures; adapter tests with the tool mocked; one optional `integration` test per installed tool

**Dependencies introduced (install when this phase starts, via Homebrew):** `semgrep`, `osv-scanner`, `gitleaks`, `trivy`. Not before.
**Exit:** scan an authorised repository and get normalised, de-duplicated raw findings.

---

## Phase 6 - Cross-repository pattern discovery

**Goal:** answer "does this known weakness appear elsewhere?"

- Pattern -> Semgrep/regex/AST query compilation for curated patterns
- Target selection **only** from the researcher's authorised list (scope manifests); no internet-wide hunting
- Rank candidates (pattern confidence, reachability hints, code context)
- Produce `candidate` findings with code location and pattern link
- **Tests:** seeded vulnerable fixture repos that must match; fixed variants that must not

**Dependencies introduced:** possibly `tree-sitter` for language-aware matching, only if Semgrep alone proves insufficient.
**Exit:** reproducible discovery run with measured precision on seeded fixtures.

---

## Phase 7 - AI-assisted analysis

**Goal:** use LLMs to accelerate analysis while keeping them non-authoritative.

- `LLMProvider` interface (`complete(prompt, schema) -> structured result`), with a **fake provider for tests**
- Prompted tasks: root-cause drafting from diff + advisory, candidate triage ("is this reachable / does the guard exist?"), explanation text
- Structured outputs validated against schemas; prompts versioned; inputs/outputs logged to the audit trail
- Never sends data from unpublished findings or third-party private code to a service without explicit opt-in per target
- **Human gate (decision needed):** choose the provider. Options: (a) Claude API (paid, per-token, separate from the Claude Pro subscription), (b) a local model runtime, (c) manual "export prompt / paste result" workflow using Claude Code. **No provider is assumed or added without asking.**
- **Tests:** deterministic via fake provider; prompt rendering snapshot tests; schema validation of malformed model output

**Exit:** AI proposals measurably help (e.g. fewer candidates reaching human review) without ever changing finding state on their own.

---

## Phase 8 - Evidence and verification

**Goal:** make "evidence-based, human-verified" real.

- `Evidence` types: code excerpt with commit hash, data-flow trace, test/PoC run in a local sandbox, tool output, screenshot/log
- Local-only reproduction harness for white-box findings (build and test in an isolated container/venv; never against a live third-party system)
- False-positive reduction: suppress known-safe idioms, dedupe, require guard-absence proof, learn from `rejected` outcomes
- Verification workflow: reviewer records verdict and rationale (human actor required by the state machine)
- **Tests:** evidence-required guards; FP suppression rules; verdict audit trail

**Dependencies introduced:** container runtime for sandboxed reproduction (Docker/Colima/OrbStack - decide then).
**Exit:** a finding can reach `human_verified` only with evidence and a recorded human verdict.

---

## Phase 9 - Report generation

**Goal:** professional, accurate drafts.

- Report model: title, summary, affected versions, CWE/CVSS (researcher-confirmed), root cause, reproduction steps, impact, suggested fix, timeline, references
- Templates (Markdown first; PDF/HTML later) adapted to organisation disclosure policy
- Pre-flight checklist (evidence present, verified, scope valid, policy read, no secrets/PII in report)
- **No submission.** Output is a file/preview the human sends themselves.
- **Tests:** golden-file report rendering; checklist failures block drafting

**Dependencies introduced:** `jinja2`.
**Exit:** a verified finding yields a report a researcher would be comfortable sending.

---

## Phase 10 - Organisations and recognition tracking

**Goal:** know *whom* to report to and *what happened* afterwards.

- `Organisation`: security contact, disclosure policy URL, bug-bounty/VDP platform, safe-harbour notes, recognition policy (Hall of Fame, CVE credit, swag, bounty)
- `Report outcome` tracking: submitted (by human), acknowledged, triaged, accepted, fixed, CVE assigned, rejected, duplicate; dates and notes
- Researcher recognition ledger (links to advisories/credits)
- Seed data entered manually or from public programme directories, human-verified
- **Tests:** repository tests; outcome transitions

**Exit:** full lifecycle tracked from candidate to recognition.

---

## Phase 11 - API and frontend

**Goal:** a usable interface once the domain logic is stable.

- FastAPI endpoints over the existing domain services (thin layer; no business logic in routes)
- AuthN/AuthZ for the single-researcher case first; localhost-bound by default
- Next.js dashboard: advisories, patterns, candidates, verification queue, reports, organisations
- OpenAPI-generated client types
- **Tests:** API tests with TestClient; frontend component and e2e tests

**Dependencies introduced:** `fastapi`, `uvicorn`; Node.js, Next.js, React, TypeScript.
**Exit:** the researcher can run the whole workflow from the UI.

---

## Phase 12 - Authorised black-box mode

**Goal:** carefully-gated testing of deployed applications.

- Scope manifests for black-box require: explicit host/path allowlist, evidence of programme or written permission, rate limits, expiry
- All network egress to targets goes through one guarded client; DNS/redirect re-checked against scope on every hop
- OWASP ZAP integration (passive first; active scans only if the manifest explicitly allows)
- Kill switch, request logging, dry-run mode that prints what *would* be sent
- **Human gate:** an independent review of the guard and egress code before first use against any real target.
- **Tests:** local test servers only; redirect-escape, DNS-rebinding, and out-of-scope request tests

**Dependencies introduced:** OWASP ZAP (Docker image or Homebrew cask), `python-owasp-zap-v2.4` or REST calls.
**Exit:** demonstrated that out-of-scope requests are impossible to send, tested adversarially.

---

## Cross-cutting work (every phase)

- Unit tests for every important module; CI (GitHub Actions: ruff + pytest) added at the start of Phase 1
- Docs updated in the same change as the code
- Architecture decisions recorded in `docs/adr/` when a choice is non-obvious
- Dependency additions justified in the PR that introduces them

## Open decisions

| Decision | Needed by | Options |
|---|---|---|
| License | before making the repo public | MIT / Apache-2.0 / AGPL / proprietary. Repository is **private** and unlicensed for now. |
| AI provider | Phase 7 | Claude API (paid) / local runtime / manual prompt workflow |
| First language/ecosystem for corpus | Phase 2 | Python (PyPI) is a natural start; JavaScript (npm) has the most advisories |
| Container runtime | Phase 8 | Docker Desktop / Colima / OrbStack |
| Git library | Phase 3 | GitPython vs `git` subprocess |

## Risks

| Risk | Mitigation |
|---|---|
| Scope creep into "scanner for everything" | Strict phases; each reviewed before the next |
| Accidental testing of unauthorised targets | Default-deny ScopeGuard built first; black-box last |
| Noisy, low-quality findings erode trust with maintainers | Evidence + human verification + FP reduction before any report |
| LLM hallucinated vulnerabilities | AI is advisory; outputs schema-validated; evidence must be reproducible |
| 16 GB RAM limits local models | AI behind an interface; no local LLM assumed; revisit at Phase 7 |
| Advisory data licensing/rate limits | Cache, respect terms, attribute sources |
| Handling sensitive unpublished findings | Git-ignored evidence dir, private repo, no third-party upload without opt-in |
