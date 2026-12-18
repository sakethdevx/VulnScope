"""Recognition intelligence: organisation records, verification, scoring, outcome tracking.

Organisation research starts in Phase 0 (manual, public sources; see docs/schemas/organisation.md).
Models, validation and scoring: Phase 1b. Persistence: Phase 2. Outcome tracking: Phase 10.

Boundary: scores order a human's reading list only. This package must never create scope manifests,
widen scope, trigger discovery or contact organisations. It sits below ``discovery``,
so discovery cannot import it.
"""
