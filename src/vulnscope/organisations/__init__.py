"""Organisation records and recognition scoring (Phase 1b).

Validates the human-researched records in ``research/organisations/`` against
``docs/schemas/organisation.md`` (v0.2), computes effective commitments and staleness, and scores a
record with the versioned rubric in ``docs/recognition-scoring.md``.

Boundary (test-enforced): nothing here creates scope manifests, calls ScopeGuard, triggers
discovery, or contacts anyone. A score orders a human's reading list and never authorises anything.
"""
