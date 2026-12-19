# VulnScope

**AI-powered Vulnerability Intelligence & Discovery Platform**

VulnScope helps independent security researchers find genuine vulnerabilities in
software and report them responsibly. It studies vulnerabilities that were
already discovered and fixed, extracts the root cause and a reusable *pattern*,
and checks whether the same weakness exists in other **authorised** projects.

> **Status:** Phase 0 - documentation, project foundation and organisation research (v0.2 plan). No application
> functionality exists yet. See [PROJECT_PLAN.md](PROJECT_PLAN.md).

---

## Table of contents

1. [Vision](#vision)
2. [Ethical and legal guardrails](#ethical-and-legal-guardrails)
3. [How it works](#how-it-works)
4. [Research modes](#research-modes)
5. [Planned features](#planned-features)
6. [Technology stack](#technology-stack)
7. [Repository layout](#repository-layout)
8. [Getting started](#getting-started)
9. [Documentation index](#documentation-index)
10. [Roadmap](#roadmap)

---

## Vision

Most vulnerabilities are variations of weaknesses that have been seen before. A
fixed CVE contains a precise record of *what went wrong* (the vulnerable code),
*what a correct version looks like* (the fix) and *why* (the advisory and CWE).
VulnScope turns that history into a research workflow:

```
Past advisories -> vulnerable/fixed diffs -> root cause -> reusable pattern
                                                              |
        human-verified report  <-  evidence  <-  candidate matches in authorised code
```

The platform assists the researcher. It does not replace their judgement, and it
never acts on its own against third-party systems.

## Ethical and legal guardrails

These are hard design constraints, not optional settings:

| Guardrail | How it is enforced |
|---|---|
| Testing only with authorisation | Every target needs an expiring **scope manifest** (see [`scopes/example.scope.yaml`](scopes/example.scope.yaml)). No manifest, expired manifest or out-of-scope request means the operation is refused (*default deny*). |
| No automatic testing of external sites | Nothing contacts a target unless a researcher explicitly starts a run against an in-scope target. There is no crawling, scanning-by-default or "discovery" of targets. |
| No automatic report submission | The reporting module produces **drafts only**. A static test (`tests/test_package.py`) fails if a `reporting` module is named like `submit`/`send`, or imports network, email, subprocess or dynamic-import facilities. This is a tripwire, not proof: it does not catch every way of sending data, so code review still applies. |
| Evidence required | A finding cannot advance past *candidate* without attached evidence. |
| Human verification required | A finding cannot be marked verified, or have a report drafted, without an explicit human sign-off recorded in the audit log. |
| Auditability | Scope decisions, analyser runs and state transitions are written to an append-only audit log. |
| Respect disclosure policy | Each organisation's disclosure and recognition policy is stored and shown before any report is prepared. |

VulnScope is for authorised security research only. Researchers are responsible
for complying with applicable laws, programme rules and disclosure policies.

## How it works

1. **Collect** advisories from OSV, GitHub Security Advisories, NVD and CWE.
2. **Build a corpus** by resolving each advisory to its vulnerable and fixed commits and storing the diff.
3. **Extract root causes** (with AI assistance) and record each as a structured pattern, curated by a human.
4. **Discover** candidate matches for those patterns in authorised repositories, using static analysis (e.g. generated Semgrep rules) and AI-assisted triage.
5. **Verify** each candidate: attach evidence, reduce false positives, and have a human confirm.
6. **Report**: generate a professional draft for the right organisation, following its disclosure policy. A human reviews and submits it.
7. **Track** acknowledgements, fixes, rejections and recognition per organisation.

## Research modes

| Mode | Input | Gate |
|---|---|---|
| **White-box** (first) | Source code from open-source repositories or explicitly authorised projects | Scope manifest listing the repositories. Read-and-analyse only by default. |
| **Black-box** (much later) | Deployed applications and API endpoints | Scope manifest with explicit host and path allowlists, rate limits and expiry, from a bug-bounty programme or written permission. |

Black-box support is intentionally the last phase, built only after the
authorisation machinery has been proven on the white-box path.

## Planned features

- Vulnerability intelligence collection (CVE, CWE, NVD, OSV, GHSA)
- Vulnerable-versus-fixed source comparison
- Root-cause extraction
- Vulnerability pattern database
- Cross-repository pattern discovery
- Static-analysis integration (Semgrep, OSV-Scanner, Gitleaks, Trivy)
- AI-assisted vulnerability analysis
- Evidence-based finding verification and false-positive reduction
- Professional vulnerability report generation
- Recognition intelligence: organisation database with verified disclosure and recognition policies, and a transparent, explainable scoring rubric (it orders a human's reading list; it never selects targets)
- Invariant-based vulnerability patterns (mechanism, preconditions, missing checks, remediation), not code snippets
- Evaluation framework: benchmark of known vulnerable/fixed cases, precision/recall/false-positive rate, cross-repository transfer, comparison with Semgrep
- Tracking of acknowledgements, accepted reports, remediations and researcher recognition

## Technology stack

| Concern | Choice | When |
|---|---|---|
| Language | Python 3.11+ | now |
| API | FastAPI | Phase 11 |
| Database | PostgreSQL (+ pgvector only if similarity search needs it) | Phase 2+ |
| Static analysis | Semgrep, OSV-Scanner, Gitleaks, Trivy | Phase 5 |
| Dynamic testing | OWASP ZAP (authorised targets only) | Phase 12 |
| Frontend | React / Next.js | Phase 11 |
| AI | Provider-agnostic interface; **manual (copy-paste) provider only**, no network provider; any API or local runtime needs your approval | Phase 7 (done) |

Dependencies are introduced **only when the phase that needs them begins**.
Runtime dependencies so far: `pydantic`, `pyyaml` (Phase 1a); `httpx`, `sqlalchemy`, `alembic`, `psycopg` (Phase 2); `unidiff` (Phase 3). No local LLM runtime is
assumed, and no paid service will be added without asking first.

## Repository layout

```
VulnScope/
├── README.md              This file
├── PROJECT_PLAN.md        Development phases and exit criteria
├── ARCHITECTURE.md        System design, modules, data model, security model
├── CONTRIBUTING.md        Conventions: style, testing, commits, review
├── SECURITY.md            How to report a vulnerability in VulnScope itself (contact TBD)
├── pyproject.toml         Packaging and tooling config (no runtime deps yet)
├── scopes/                Target authorisation manifests (only the example is committed)
├── research/organisations/  Manually researched, human-verified organisation records (+ template, pilot workflow)
├── src/vulnscope/         Application package
│   ├── core/              Config, ScopeGuard, audit log, finding state machine
│   ├── intel/             OSV / GHSA / NVD / CWE collectors
│   ├── corpus/            Vulnerable-vs-fixed diff corpus
│   ├── patterns/          Root causes, security invariants, pattern database
│   ├── discovery/         Cross-repository pattern matching
│   ├── analysis/          Static analysers and AI-assist interface
│   ├── evaluation/        Benchmark, metrics, baselines, transfer measurement
│   ├── findings/          Evidence, verification, false-positive reduction
│   ├── reporting/         Report drafting (never submission)
│   ├── organisations/     Organisation records, recognition scoring, outcome tracking
│   ├── storage/           PostgreSQL models, repositories, migrations
│   └── api/               FastAPI layer
├── tests/                 Unit tests (mirrors src/ layout)
└── docs/
    ├── organisation-research-protocol.md   Manual research procedure
    ├── recognition-scoring.md   Scoring rubric (v0.1 draft)
    ├── schemas/           Organisation record schema + fictional example
    └── adr/               Architecture decision records (0001: modular monolith)
```

A `frontend/` directory will be added in Phase 11. Runtime data (`data/`,
`workspace/`, `evidence/`) is git-ignored because it may contain third-party code
or unpublished findings.

## Getting started

Requires Python 3.11 or newer and Git. Nothing else needs to be installed yet.

```bash
git clone https://github.com/sakethdevx/VulnScope.git && cd VulnScope
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"      # installs pytest, pytest-cov, ruff only

pytest                       # foundation smoke and documentation-consistency tests
ruff check .                 # lint
ruff format --check .        # formatting
```

## Documentation index

| Document | Purpose |
|---|---|
| [PROJECT_PLAN.md](PROJECT_PLAN.md) | Phases, deliverables, exit criteria, when each dependency arrives |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Module responsibilities, data flow, security model, decisions |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Conventions and workflow |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability in VulnScope itself |
| [docs/organisation-research-protocol.md](docs/organisation-research-protocol.md) | Step-by-step manual organisation research |
| [docs/schemas/organisation.md](docs/schemas/organisation.md) | Organisation record schema (preliminary) |
| [docs/recognition-scoring.md](docs/recognition-scoring.md) | Transparent recognition scoring rubric (draft) |
| [docs/adr/0001-modular-monolith-and-dependency-direction.md](docs/adr/0001-modular-monolith-and-dependency-direction.md) | Why a modular monolith, and the import rule |

## Roadmap

| Phase | Theme |
|---|---|
| 0 | Documentation, foundation and organisation research (records drafted; awaiting human verification) |
| 1a / 1b | (**1a, 1b done**) Core safety (ScopeGuard, audit, state machine) / organisation records and recognition scoring |
| 2 | (**done**; PostgreSQL path tested only when a database URL is supplied) Advisory intelligence ingestion + PostgreSQL |
| 3 | (**tooling done; the pairs themselves are a human task, none exist yet**) Curated vulnerable/fixed corpus (50-100 pairs) and benchmark seed |
| 4 | (**schema and rules done; the library is empty until a human curates patterns**) Root causes, security invariants and pattern database |
| 5a / 5b | (**both built**; the four analyser tools are not installed here, and no benchmark exists until a human curates pairs) Static-analysis integration / evaluation framework and baselines |
| 6 | (**built**; real Semgrep matching is an optional integration test that has not been run) Cross-repository discovery |
| 7 | AI-assisted analysis (manual provider first) and AI evaluation |
| 8 | Evidence and verification |
| 9 | Report generation |
| 10 | Outcome tracking and recognition ledger |
| 11 | API and frontend |
| 12 | Authorised black-box mode |

Each phase is reviewed before the next begins.
