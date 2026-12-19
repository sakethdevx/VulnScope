# Corpus pairs

One `<id>.pair.yaml` per curated vulnerable/fixed pair (schema: `src/vulnscope/corpus/pair.py`).

**This directory is intentionally empty.** Every pair is written by a human curator who reads the
advisory and the fix, states the root cause in their own words, labels the vulnerable location and
verifies that the fix removes the weakness. No tool and no AI assistant writes a pair.

Start with 50-100 pairs, run an audit sample (`vulnscope.corpus.audit_sample`) after a cooling-off
period, and expand only after the measured label-error rate is acceptable. The first language or
ecosystem is still an open decision (see `PROJECT_PLAN.md`).
