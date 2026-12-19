# Pattern library

One `<id>.pattern.yaml` per pattern (schema: `src/vulnscope/patterns/models.py`).

**This directory is intentionally empty.** A pattern records *why* code is vulnerable: the mechanism,
the security invariant stated positively, preconditions, the missing check, remediation ranked from
real fixes, counter-examples and provenance. It is built from `dev`-split corpus pairs only, starts as
`draft`, and becomes `curated` only when a human reviews it. Nothing here is generated or invented.
Aim for roughly 10-30 curated patterns for the first language and CWE families.
