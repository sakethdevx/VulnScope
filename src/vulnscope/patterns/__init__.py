"""Root causes, security invariants and the pattern database (Phase 4).

A pattern states *why* code is vulnerable (mechanism and invariant), not what it looks like. A code
snippet alone is never a pattern: the model rejects patterns missing a mechanism, an invariant,
preconditions, remediation, provenance or any counter-example. Detectors are separate, derived
artefacts that implement a pattern's invariant. Patterns are built from the ``dev`` split only and
are used for discovery only once a human has made them ``curated``. No patterns are shipped.
"""
