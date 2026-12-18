# Recognition scoring (rubric v0, draft)

Status: **Phase 0 design.** Implemented as pure, tested functions in Phase 1b. The rubric is versioned
(`rubric_version`) and every result records which version produced it.

## Purpose and non-goals

Recognition by organisations for **valid** reports is a primary project objective, so it is a
legitimate input to *which organisations to research first*. The score helps a researcher **order
their reading list**. It is not a decision-maker.

- It does **not** select targets. A human reads the policy and scope, then decides, then writes a scope manifest.
- It does **not** authorise anything. ScopeGuard never consults a score.
- It does **not** trigger discovery, scanning or contact. The scoring module has no such code (test-enforced).
- It does **not** reward volume. Recognition is never a reason to file low-quality, unverified or out-of-scope
  reports; the evidence and human-verification gates apply regardless of any score.

## Design rules

1. **Four independent sub-scores**, shown together as a profile. They are *not* collapsed into one opaque
   number by default.
2. **Transparent:** a published rubric (below); every point traces to a criterion, a source URL and a quote.
3. **Verified data only.** Fields from `draft` or `stale` records contribute nothing and are flagged. Unverified
   claims cannot raise a score.
4. **Unknown is not zero.** Unknown criteria are displayed as "unknown" and excluded from the maximum, so missing
   research is visible rather than punished silently.
5. **Blockers are not subtracted points.** They are listed prominently and exclude the organisation from the
   shortlist until a human records an override with a reason.
6. **Capped and anti-gaming.** Counts saturate (the 10th acknowledgement adds nothing). Evidence must be public and
   dated. Self-reported claims without a URL score zero.
7. **Recognition is not money.** Bounty presence is a minor, separate criterion; it must not dominate selection.

## The four dimensions (each 0-100)

### A. Explicit recognition commitment
What the organisation *promises*, in writing, in an official dated place.
| ID | Criterion | Points |
|---|---|---|
| A1 | Written policy says valid reporters are credited publicly (advisory credit / hall of fame / acknowledgements) | 40 |
| A2 | Commits to CVE credit or CVE assignment (is, or works with, a CNA) | 20 |
| A3 | Defined reward or recognition tiers (any kind, incl. non-monetary) | 15 |
| A4 | Credit handling described (opt-in/opt-out, name format) | 15 |
| A5 | Commitment lives on an official, stable, dated URL (not social media or chat) | 10 |

Discretionary wording ("may", "at our discretion") earns **half** points for A1-A3.

### B. Evidence of actual recognition
What has *happened*, independent of promises.
| ID | Criterion | Points |
|---|---|---|
| B1 | Public acknowledgements of external researchers in the last 24 months: 1 -> 25, 3-9 -> 40, 10+ -> 50 (saturates) | 0-50 |
| B2 | Acknowledgements for comparable issues (e.g. source-code vulnerabilities, not only web-app bugs) | 15 |
| B3 | Most recent acknowledgement within 12 months | 15 |
| B4 | Independent corroboration (e.g. credits in GHSA/OSV/NVD, not only on the organisation's own page) | 20 |

### C. Authorised research opportunity
Whether we may lawfully and practically do the work. **Acts as a gate**, not just a score (see Shortlisting).
| ID | Criterion | Points |
|---|---|---|
| C1 | Explicit in-scope assets listed, or public open-source repositories with a published security policy | 30 |
| C2 | Source-code analysis explicitly permitted and safe harbour stated | 25 |
| C3 | Prohibited activities clearly enumerated | 15 |
| C4 | Assets fit our supported languages/ecosystems | 20 |
| C5 | Findings can be reproduced locally; no testing of production systems required | 10 |

### D. Reporting and triage transparency
How predictable the process is.
| ID | Criterion | Points |
|---|---|---|
| D1 | Clear reporting channel (security.txt, SECURITY.md, platform, private advisory form) | 25 |
| D2 | Published acknowledgement/triage targets | 25 |
| D3 | Published disclosure timeline / coordinated disclosure policy | 20 |
| D4 | Public evidence of responsiveness (advisory timelines, platform statistics) | 20 |
| D5 | Secure channel available (PGP, private advisory, platform) | 10 |

## Blockers (not scored)

Shown prominently; exclude from the shortlist until a human overrides with a recorded reason:
policy forbids source-code analysis; NDA required before research; independent researchers excluded;
no assets we can lawfully test; record unverified or stale; policy contradicts itself on scope.

## Shortlisting (a reading list, not a target list)

1. Exclude records that are not `verified`, are `stale`, or have un-overridden blockers.
2. Require **C >= threshold** (default 50): authorisation opportunity is a gate.
3. Order by researcher-chosen weights over A, B, D (weights stored with the run; default shows the four sub-scores
   and sorts by A+B). No hidden weights.
4. Output is a ranked list **with explanations** ("A1 +40: 'Reporters are credited...' [url]").
5. A human then reviews the policy and scope for any organisation they want to pursue and records that review.
   Only then may they write a scope manifest. The tool never advances an organisation automatically.

## Validation of the rubric itself

- Unit tests with synthetic records: each criterion adds exactly its points; caps hold; unknowns are excluded from
  the maximum; stale/draft records score zero and are flagged; blockers exclude.
- Property test: scores are monotonic (adding verified evidence never lowers a score).
- During the Phase 0 pilot (5-10 organisations), the researcher checks whether the profile matches their own
  judgement; disagreements change the rubric (new `rubric_version`), not the individual result.
- Phase 10 recalibration: compare predicted recognition with **actual outcomes** of reports; adjust weights openly.
