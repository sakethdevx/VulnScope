# ADR 0001: Modular monolith with one-way module dependencies

- **Status:** Accepted (architecture v0.2 approved by the project owner)
- **Date:** 2026-12-18
- **Related:** [ARCHITECTURE.md](../../ARCHITECTURE.md) sections 2 and 6

## Context

VulnScope is built and operated by one researcher on one laptop (16 GB RAM). The domain is still being discovered, and the
project has a hard safety requirement: no component may reach a target, submit a report, or be steered by recognition
scores without passing explicit authorisation and human-verification controls.

We need an architecture that is simple to build and debug, keeps responsibilities separate, and makes the safety
properties structural rather than conventional.

## Decision

1. **Modular monolith.** One Python distribution (`vulnscope`) with separate packages under `src/vulnscope/`. No microservices, no message
   broker, no separate deployables.
2. **One-way dependencies.** A module may import only from modules in rows *below* it:

   ```
   L7  api
   L6  reporting   evaluation
   L5  findings
   L4  discovery   analysis
   L3  patterns
   L2  corpus
   L1  intel   organisations
   L0  storage   core
   ```

   - A module never imports from a higher layer.
   - Modules in the same row never import each other.
   - Exception: `storage` may import `core` (settings, errors); `core` imports nothing from the other modules.
   - Domain modules do not import `api`, and reach the database only through `storage` repositories.
3. **Safety by position.**
   - `organisations` sits below `discovery`, so recognition scores have no import path into target selection or scanning.
   - Everything that can reach a target takes a `ScopeGuard` (in `core`) as a required argument.
   - `reporting` is a leaf with respect to the outside world: it produces drafts and contains no sending code.
4. **Enforcement.** An import-direction test (Phase 1a) fails the build when an import violates the table above. Until then the rule is
   enforced by review and by the smoke tests that pin the module list.

## Consequences

**Positive**
- Simple deployment and debugging; fast local tests; one place to run and trace the full pipeline.
- Boundaries are explicit, so a module can be extracted later if ever needed.
- The most important safety properties follow from the import graph and can be tested mechanically.

**Negative / costs**
- Discipline is required; without the import-direction test the boundaries can erode. (Mitigation: Phase 1a test.)
- Cross-cutting needs (for example, an organisation score wanted in discovery) cannot be satisfied by a quick import. They
  must be solved by an explicit, reviewed design. This is intended.
- Shared process and database mean a defect in one module can affect others; mitigated by tests and by running untrusted code only in a sandbox (Phase 8).

## Alternatives considered

| Alternative | Why not |
|---|---|
| Microservices | Operational overhead with no benefit for a single-researcher, single-machine tool |
| Flat package with free imports | Nothing stops scores, scanners or reporting from reaching places they must not |
| Layered by technology (`models/`, `services/`, `routes/`) | Hides the domain boundaries that carry the safety rules |
| Organisation data in a higher layer (original Phase 10 placement) | Would let discovery or other pipeline modules depend on it; rejected in v0.2 |

## Revisit when

- A module needs to scale or deploy independently.
- A second user or team is added, changing the trust and deployment model.
- The import-direction test shows the layering is repeatedly worked around.
