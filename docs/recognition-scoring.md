# Recognition scoring (rubric v0.1.1, draft)

Status: **Phase 0 design.** Implemented as pure, tested functions in Phase 1b. The rubric is versioned
(`rubric_version`, currently `0.1.1`) and every result records which version produced it.

| Rubric version | Change |
|---|---|
| 0.0 | Initial draft. |
| 0.1 | Added explicit bounty criterion (A6) and rebalanced A3; defined normalisation (raw points, assessed maximum, coverage); clarified C4; shortlist uses raw points and a coverage requirement. Dimension maxima remain 100. |
| 0.1.1 | **Documentation clarifications only** (see "Clarifications in 0.1.1"): effective commitments, period-dated acknowledgements, `unspecified` assets. **No criterion's points, no dimension maximum and no shortlist threshold changed.** |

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
4. **Unknown is not zero** (see Normalisation). Unassessed criteria are shown as unknown and reduce *coverage*,
   so missing research is visible rather than silently punished or silently rewarded.
5. **Blockers are not subtracted points.** They are listed prominently and exclude the organisation from the
   shortlist until a human records an override with a reason.
6. **Capped and anti-gaming.** Counts saturate (acknowledgements beyond the 10th add nothing). Evidence must be public and
   dated. Self-reported claims without a URL score zero.
7. **Recognition is not money.** A monetary bounty is a deliberately small, separate criterion (**A6, 5 points**). It can
   never outweigh credit, CVE credit or documented recognition practice, and it is not used to order the shortlist
   by default.

## Criterion outcomes

Each criterion ends in exactly one of three states, recorded from the (verified) organisation record:

| Outcome | Meaning | Points | Counts toward assessed maximum |
|---|---|---|---|
| **earned** | Evidence found (fully or partially) | its points (or the partial amount) | yes |
| **not earned** | Policy read in full; the thing is absent (`absent` / `false`) | 0 | yes |
| **unknown** | Not assessed or not determinable (`unknown`) | 0 | **no** |

## The four dimensions (each 0-100 maximum)

### A. Explicit recognition commitment
What the organisation *promises*, in writing, in an official dated place.
| ID | Criterion | Points |
|---|---|---|
| A1 | Written policy says valid reporters are credited publicly (advisory credit / hall of fame / acknowledgements) | 40 |
| A2 | Commits to CVE credit or CVE assignment (is, or works with, a CNA) | 20 |
| A3 | Defined recognition tiers or non-monetary rewards (e.g. letter of recognition, swag) | 10 |
| A4 | Credit handling described (opt-in/opt-out, name format) | 15 |
| A5 | Commitment lives on an official, stable, dated URL (not social media or chat) | 10 |
| A6 | Monetary reward (bounty) offered; **deliberately minor** | 5 |

Discretionary wording ("may", "at our discretion") earns **half** points for A1-A3 and A6. Half points are exact and never
rounded (discretionary A6 = 2.5), so points may be fractional. Implementations must use exact arithmetic (integers, `Fraction` or
`Decimal`, not binary floats), and must compare coverage as integer points (e.g. `assessed_max >= 80`), not as floating-point percentages.

### B. Evidence of actual recognition
What has *happened*, independent of promises.
| ID | Criterion | Points |
|---|---|---|
| B1 | Public acknowledgements of external researchers in the last 24 months: 0 -> 0, 1-2 -> 25, 3-9 -> 40, 10 or more -> 50 (saturates at 10) | 0-50 |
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
| C4 | Assets fit the researcher's configured ecosystems (see below) | 20 |
| C5 | Findings can be reproduced locally; no testing of production systems required | 10 |

**C4 definition.** The first corpus ecosystem is an open decision (Phase 3; Python is the lean). Until then there is
no meaningful "supported" set. Therefore:
- The researcher's supported ecosystems live in a settings value `supported_ecosystems` (introduced in Phase 1b; a list such as `[python]`).
- C4 compares it with the record's `identity.ecosystems`: any overlap with a permitted asset -> earned (20); records with
  ecosystems but no overlap -> not earned; **if `supported_ecosystems` is empty or the record's ecosystems are unknown, C4 is `unknown`**, not zero.
- During the Phase 0 pilot C4 is simply left unassessed.

### D. Reporting and triage transparency
How predictable the process is.
| ID | Criterion | Points |
|---|---|---|
| D1 | Clear reporting channel (security.txt, SECURITY.md, platform, private advisory form) | 25 |
| D2 | Published acknowledgement/triage targets | 25 |
| D3 | Published disclosure timeline / coordinated disclosure policy | 20 |
| D4 | Public evidence of responsiveness (advisory timelines, platform statistics) | 20 |
| D5 | Secure channel available (PGP, private advisory, platform) | 10 |

## Normalisation: raw points, assessed maximum, coverage

For each dimension the engine reports **three numbers and a range**, never a bare percentage:

| Quantity | Definition |
|---|---|
| **raw** | Sum of points from criteria whose outcome is *earned*. This is the proven floor. |
| **assessed_max** | Sum of the maximum points of criteria whose outcome is *earned* or *not earned* (i.e. not unknown). |
| **coverage** | `assessed_max / 100`. How much of the dimension has actually been researched. |
| **normalised** | `raw / assessed_max`, shown **only alongside coverage**; `n/a` when `assessed_max = 0`. |
| **range** | `raw` to `raw + (100 - assessed_max)`: the floor and the ceiling if every unknown criterion were earned. |

Example: A1 earned (40), A2 not earned, everything else unknown -> raw 40, assessed_max 60, coverage 60%,
normalised 67%, range 40-80.

Why: a record where only one criterion was researched and earned must not look like 100%. Ordering and gating use
**raw** (the floor) and **coverage**, never `normalised` alone, so unresearched criteria can neither help nor hurt silently.
Draft and stale records have raw 0, assessed_max 0 and are flagged as *not scoreable*.

## Blockers (not scored)

Shown prominently; exclude from the shortlist until a human overrides with a recorded reason:
policy forbids source-code analysis; NDA required before research; independent researchers excluded;
no assets we can lawfully test; record unverified or stale; policy contradicts itself on scope.

## Shortlisting (a reading list, not a target list)

1. Exclude records that are not `verified`, are `stale`, or have un-overridden blockers.
2. Require **C raw >= threshold** (default 50) **and C coverage >= 80%** (default): an authorisation opportunity must be
   *demonstrated*, not assumed from missing data. Note: while C4 is `unknown` (the default until `supported_ecosystems` is set),
   the highest attainable C coverage is exactly 80%, so the default gate passes only when C1, C2, C3 and C5 are **all** assessed
   and the raw points are at least 50.
3. Order by researcher-chosen weights over the raw points of A, B, D (weights stored with the run; default shows the four
   profiles and sorts by A raw + B raw). No hidden weights.
4. Output is a ranked list **with explanations** ("A1 +40: 'Reporters are credited...' [url]") and each dimension's coverage.
5. A human then reviews the policy and scope for any organisation they want to pursue and records that review.
   Only then may they write a scope manifest. The tool never advances an organisation automatically.

## Clarifications in 0.1.1 (documentation only)

These say how existing criteria apply to fields introduced in organisation schema v0.2 (see
[the schema](schemas/organisation.md)). They add no points, move no threshold and raise no ceiling.

1. **Effective commitments.** A1, A2, A3 and A6 are decided on the **effective** commitment of the mechanism
   (the weakest stated commitment among the mechanism, what it depends on and what conflicts with it; see "Effective commitment" in the schema),
   not the stated one. Effective `explicit` earns full points; effective `discretionary` earns half (the existing rule); effective `unknown` leaves
   the criterion `unknown`; effective `absent` is *not earned*. Explanations show the stated and the effective value side by side, so a
   promise "along with a reward" cannot score above the reward it depends on.
2. **Period-dated acknowledgements.** B1 and B3 use `published_on`. An acknowledgement that has only a `published_period` counts toward a
   window only if the **whole period** lies inside it, after clipping a period that ends in the future to the evaluation date. Otherwise it does
   not count for that window and the explanation says the period straddles it. Saturation at 10 is unchanged.
3. **`unspecified` assets.** An asset listed with `mode: unspecified` can support C1 (an explicit in-scope listing). It never earns C2, which needs source-code analysis
   explicitly permitted, and never earns C5. C2 and C5 stay `unknown` unless a human read of the policy text establishes an outcome. C4 is unaffected.

Response statements (`reporting.response_statements`) are informational and are **not** scored; D2 continues to use the plain-day response targets only.

## Validation of the rubric itself

- Unit tests with synthetic records: each criterion adds exactly its points; caps hold; unknowns reduce coverage but not raw;
  the normalisation worked example above holds; draft/stale records are not scoreable; blockers exclude; dimension maxima sum to 100.
- Property test: raw is monotonic (adding verified evidence never lowers it).
- During the Phase 0 pilot (5-10 organisations), the researcher checks whether the profile matches their own
  judgement; disagreements change the rubric (new `rubric_version`), not the individual result.
- Phase 10 recalibration: compare predicted recognition with **actual outcomes** of reports; adjust weights openly.

## Implementation notes (Phase 1b; interpretation choices for the human review gate)

`vulnscope.organisations.scoring` implements rubric 0.1.1 exactly as written, with `Fraction` arithmetic and integer coverage. Where the rubric
leaves a mapping to judgement, the implementation takes the **conservative** reading, so missing data can never raise a score. No points,
maxima or thresholds were changed. The researcher should confirm or change these mappings; a change is a new `rubric_version`.

| Criterion | How the record is read |
|---|---|
| A1 | Public-credit mechanisms (`hall_of_fame`, `advisory_credit`, `acknowledgements_page`): the strongest **effective** commitment wins |
| A2, A3, A6 | Same rule over `cve_credit`; over `letter_of_recognition`, `swag` and any non-bounty mechanism with `tiers`; over `bounty` |
| A4 | Earned if any mechanism states `opt_out_of_credit` as `true` or `false`; otherwise unknown |
| A5 | **Always unknown for now**: it needs a dated official page, and the schema records when a page was *retrieved*, not when the policy was published or revised |
| B1, B3 | As clarified in 0.1.1 (windows of 24 and 12 months, periods counted only when wholly inside, future ends clipped). Zero countable entries is **unknown**, not 0, because an empty or partial list means "none recorded" |
| B2 | **Always unknown for now**: no field records whether an acknowledgement concerned a comparable issue |
| B4 | Earned if any acknowledgement is independently corroborated (`true`); not earned only if every recorded one is `false` |
| C1 | Earned if any in-scope asset is listed (including `unspecified`), or an open-source project has a read security policy |
| C2 | Needs a `whitebox` asset **and** an `explicit` safe harbour. `unspecified` never earns it |
| C3, C5 | C3: any prohibited activity recorded. C5: a `whitebox` asset exists (never `unspecified`) |
| C4 | Uses the `supported_ecosystems` setting; unknown while it or the record's ecosystems are empty |
| D1-D5 | D1 from `channels_status`; D2 from plain-day targets only; D3 from `coordinated_disclosure` or a window; D4 from `responsiveness_evidence`; D5 from an encrypted channel or a PGP fingerprint/key URL |

`not earned` is used only where the record positively says the thing is absent or false. The five pilot records are drafts, so they are
**not scoreable** and the shortlist is empty until a human verifies at least one.
