"""Vulnerable-versus-fixed corpus (Phase 3).

Quality over quantity: a pair is admitted only when a human curator has met the rubric in
``pair.admission_problems``. This package holds the pair schema, repository-level dev/test splits
with leakage checks, guarded clone and diff extraction, and the audit sampler. It contains no
curated data: every admitted pair is written by a human. The first language/ecosystem is an open
decision and nothing here assumes one.
"""
