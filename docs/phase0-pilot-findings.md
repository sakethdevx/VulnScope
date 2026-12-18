# Phase 0 pilot findings (working notes, v1)

Status: **working notes for the pilot review.** Nothing here changes the
[schema](schemas/organisation.md), the [rubric](recognition-scoring.md) or the
[research protocol](organisation-research-protocol.md). They are inputs to the revision that closes Phase 0
(protocol section 9). v0 written 2026-12-18; v1 is the evidence-reconciliation pass of the same day.

## 1. Records and what was read

All five records are `status: draft`, `verified_by` / `verified_on` null, `prepared_with_ai: true`. None authorises testing.

| Record | Official pages read (AI-assisted, 2026-12-18) | State |
|---|---|---|
| [who.yaml](../research/organisations/who.yaml) | policy page (complete); researcher list (about 52% read verbatim) | draft |
| [impactguru.yaml](../research/organisations/impactguru.yaml) | bug-bounty page; Hall of Fame page | draft |
| [zepto.yaml](../research/organisations/zepto.yaml) | **none: two reads each returned an empty HTTP 202** | draft, entirely unknown |
| [paytm.yaml](../research/organisations/paytm.yaml) | programme page; scope page; report page (read as text, nothing submitted); Hall of Fame page | draft |
| [act-fibernet.yaml](../research/organisations/act-fibernet.yaml) | bug-bounty page; disclaimer page | draft |

The original prose drafts (`*.md` in the same directory) are unchanged.

**How the pages were read.** Each cited URL was fetched once per pass through an AI fetch tool: no other page or link was followed
(including a Paytm PGP key file and an ACT PDF), nothing was submitted, no login was used and nobody was contacted. The ImpactGuru
page shows a shared test-portal credential; it was not copied, recorded or used. Every quote is AI-read and **must be re-checked by a
human** against the live page. Pages were read as converted markup, so script-rendered content may be missing, and apostrophes or
dashes may have been normalised. `unknown` or `[]` for a page that was read means "not found by the AI read or not assessed", **not**
`absent`.

## 2. Resolved findings

Resolved means: the second read gave a definite answer and the record now reflects it. A human re-check is still required.

| # | Finding | Result |
|---|---|---|
| R1 | WHO quotes (recognition, scope, DoS, private data, 90-day confidentiality, automated reports, social engineering, pro bono, PGP) | All matched the page. |
| R2 | WHO "(at their discretion)" | In context it appears to mean the reporter's discretion; the first draft said WHO's. Recorded with a "human to confirm" note. |
| R3 | WHO "PGP required" | Page says findings "should" be communicated with PGP. Corrected earlier; confirmed. |
| R4 | WHO acknowledgement dates | The three recorded dates (2026-10-23, 2026-10-03, 2026-09-29) are present on the list. Three more were added (2026-09-28, 2026-09-26, 2026-09-25). A "20 August" entry with no year is **not** recorded. |
| R5 | ImpactGuru Hall of Fame wording | The page has two different sentences (Bounty section: "...will also be given a certificate and an honourable mention..."; Targets introduction: "...will be given a certificate and also a honourable mention..."). The original draft blended them. The Bounty-section wording is the quote; the other is noted. |
| R6 | ImpactGuru Hall of Fame source | Added to `policy_sources`. It is a real list of 64 name entries, 2021 to 2026. |
| R7 | Paytm third-party-disclosure quote | Was a fragment. Now the complete sentence ("...all bug reports are to remain at the reporter and Paytm's discretion."). |
| R8 | Paytm Rules bullets previously only paraphrased | Now recorded verbatim (privacy/data/disruption; social engineering, spam, DDoS, physical). |
| R9 | Paytm scope | Seven domain groups are printed on the scope page (kept in the record's notes). No app identifiers, no out-of-scope list, no testing-method wording. |
| R10 | Paytm reporting | A web form on the programme site, not an email address. Required fields recorded. No account is stated. A PGP public key is offered by link; no fingerprint is printed. |
| R11 | Paytm response guidance | "Please allow us up to 7 days to respond before sending another email on the matter." Recorded in notes only (see S7). |
| R12 | ACT quotes | The first-pass quotes were fragments; they are now complete sentences. |
| R13 | ACT bounty | Confirmed: a bounty with a schedule is promised, and the same policy says it is "not obliged" to pay and that awards are at its "sole discretion" and "case-by-case". All three statements are kept as separate entries. |
| R14 | ACT safe harbour | The legal-action sentence is present on the bug-bounty page only (not on the disclaimer page). Recorded as `explicit`, flagged for human confirmation of the classification. |
| R15 | ACT "second policy location" | The disclaimer page carries the Vulnerability Disclosure Policy text. Scope, exclusions and process match; it lacks the bounty schedule, safe harbour, response time, eligibility and encryption wording. |
| R16 | ACT legal name | The bug-bounty page names "Atria Convergence Technologies Limited (ACT)". The disclaimer's trademark notice names "ACT Telecom Pvt Limited". |
| R17 | Testing mode, permission, safe harbour, disclosure rights | Not inferred anywhere. Where the schema forces a value the policy does not state (`mode`), nothing was recorded as a structured entry (see S4). |

## 3. Remaining uncertainties

All five: re-check of every quote by a human; policy dates (none shown on any page); safe harbour except ACT; `requires_nda`;
`requires_account_or_platform`; `coordinated_disclosure`; `disclosure_window_days`; `public_disclosure_permitted`; response targets; blockers;
`content_sha256`; `verification.*`.

- **WHO:** the rest of the researcher list (about 48% unread; the tool's summary of it was discarded as unreliable; the list is not strictly
  chronological, so "most recent" is not claimed); handles; whether any entries have independent corroboration (no CVE ids seen in the read
  portion); the PGP fingerprint, which is printed on the page and must be copied by hand; whose discretion "(at their discretion)" means.
- **ImpactGuru:** the contact address (hidden by a script); whether the Hall of Fame page is complete or script-rendered; whether
  `discretionary` or `explicit` is the right commitment for the certificate and Hall of Fame; whether the test portal still works (not to be used
  by this project); mobile app identifiers; the legal terms and Terms of Service linked from the page.
- **Zepto:** everything. The policy page returns an empty body to this tool. The researcher's description (discretionary recognition, no cash
  reward) cannot be recorded until the text is available, because a verbatim quote is required.
- **Paytm:** whether `bugbounty.paytm.com` is operated by Paytm; whether the report form behaves as its labels suggest (read as converted
  markup only); where PGP-encrypted material should be sent; the PGP key file; the Hall of Fame entry handles; the mapping of the 7-day guidance.
- **ACT:** which of the three bounty statements governs; whether the classification of the legal-action sentence as `explicit` is right (it is
  conditional and excludes other entities' systems); the linked "Bug Bounty Program Terms" PDF (not read; its host name contains "preprod");
  the entity name; the real asset scope; the researcher's own eligibility; the unverified "CSIRT member will review" claim.

## 4. Schema gaps (for the schema revision)

| # | Gap | Seen in | Status |
|---|---|---|---|
| S1 | `prior_acknowledgements.published_on` needs a full date; lists give only a year (Paytm) or a quarter range (ImpactGuru) | Paytm, ImpactGuru | open |
| S2 | `subject` is required, but a list can show names with no subject; `credited_as` is required although names are personal data (`unknown` used for WHO) | Paytm, ImpactGuru, WHO | open |
| S3 | `retrieved_on` is required, but "attempted, page unreadable" cannot be expressed; `retrieved_on: null` and `policy_sources: []` were used (a deliberate deviation) | Zepto | open |
| S4 | `permitted_assets.mode` has only `whitebox` / `blackbox`. None of the policies states a testing mode, so no structured scope entry could be written without inferring one. Scope wording is held in notes. **This prevents recording any scope** | all four read | open, escalated |
| S5 | No field for explicitly excluded assets (sandbox, staging, other entities' systems); squeezed into `prohibited_activities` | ImpactGuru, Paytm, ACT | open |
| S6 | `prohibited_activities` mixes activities with excluded report types ("automated scanner-generated reports") | WHO, Paytm | open |
| S7 | Response targets have no unit (working days), no best-effort flag, and no way to say a statement is advice about following up. "Inputs within 5 working days" (ACT) and "allow up to 7 days to respond" (Paytm) name no ack/triage/fix stage | ACT, Paytm, ImpactGuru | open |
| S8 | A recognition mechanism can depend on another discretionary one; one `commitment` value cannot express it | ImpactGuru | open |
| S9 | Several, possibly conflicting, statements about the same mechanism inside one document (ACT has three bounty statements); the protocol's conflict rule covers scope and permission only, and the rubric does not say which entry A6 should use | ACT | open |
| S10 | Ambiguous discretion wording | WHO | narrowed: reads as the reporter's discretion; still needs a human |
| S11 | `public_disclosure_permitted` and `disclosure_window_days` do not fit "confidential for at least 90 days", "only with prior written consent" or "at the reporter and Paytm's discretion"; left `unknown` | all four read | open |
| S12 | No place for researcher-eligibility conditions (age, employer approval, offence record, UPI payment, declarations) | ACT, WHO, Paytm, ImpactGuru | open |
| S13 | No structured reward data (amounts, currency, payment method) and no certificate tiers (relevant to rubric A3) | Paytm, ACT | open |
| S14 | `kind` has no value for an intergovernmental agency (`other` used) | WHO | open |
| S15 | No way to record pages known to matter but not read (a PDF terms document, a PGP key file) | Paytm, ACT | open |
| S16 | Obfuscated contact address: `address_or_url: unknown` used | ImpactGuru | open |
| S17 | Reporting channel by web form: no field for form fields, and a PGP option whose destination is not stated cannot be tied to a channel; `encrypted: unknown` used | Paytm | new |
| S18 | A quote that is the whole of one sentence versus a fragment: the schema says "1-2 sentences" but the first-pass quotes were fragments of longer sentences. No field marks a quote as complete | ACT, Paytm | new |
| S19 | Two wordings of the same promise on one page (ImpactGuru Hall of Fame); one `quote` field holds only one | ImpactGuru | new |

## 5. Protocol gaps and tensions

- **P1. AI-assisted reading.** Protocol 0.2 says no automated collection and a human reads each page; section 4 allows `prepared_with_ai`.
  This pilot used AI-assisted single-page reads (two passes). Decide whether that is allowed and how it should be recorded.
- **P2. "Not found" by an AI reader.** The protocol allows `absent`/`false` only after a complete human read and does not say how an AI pass
  records "looked, saw nothing". These records use `unknown` plus a note.
- **P3. Unreadable, truncated or script-rendered pages.** Not covered (Zepto empty body; WHO list 52% read; ImpactGuru and Paytm lists may be script-rendered).
- **P4. Prose first.** The prose drafts did not follow the protocol (YAML, per-claim sources and dates). A statement that prose notes are not records would help.
- **P5. Quote integrity.** The first drafts contained headings, fragments and a blended sentence presented as quotes. A checklist item "contiguous
  verbatim copy; complete sentence or marked with [...]" would catch this. The reconciliation pass found that this was a real failure mode.
- **P6. Test coverage.** `tests/test_docs_consistency.py` only checks that a record is not verified without a human. Nothing in the repo checks
  records against the schema; a one-off script outside the repo did.
- **P7. Rechecking after a policy change.** A second read can show the first was wrong (ACT's bounty, ImpactGuru wording). The protocol's "restart the
  record" rule is written for a page that changed between visits, not for a reader's error.

## 6. Conflicts between policies and VulnScope's design (decisions for the owner)

These are not schema problems. They affect whether these organisations are suitable at all.

- **D1. Automation.** WHO (out-of-scope list), ImpactGuru (a ban) and Paytm (excluded reports) exclude or prohibit automated tools or scanner reports. ACT:
  none found. Zepto: unread. VulnScope's discovery stage must not be pointed at them.
- **D2. Evidence retention.** Paytm: "Researchers must destroy all artifacts created to document vulnerabilities." VulnScope needs evidence for a finding to advance.
  Paytm's "must not proceed further" after system access may also limit what evidence can be collected.
- **D3. No white-box target.** The four read policies describe company or agency web and mobile services and none states a testing mode or permits
  source or binary analysis. The README suggested a mix that includes open-source projects with `SECURITY.md` and published advisories; the pilot set has none.
- **D4. Rubric consequence (a reading, not a score).** C2 (source analysis plus safe harbour) and C5 (no production testing) cannot be earned for these
  programmes, and C4 is unknown, so C raw is at most C1 + C3 = 45 against the default gate of 50. Even fully verified, none of the five would pass the
  default shortlist gate. The rubric may be behaving as intended; that should be confirmed deliberately.
- **D5. Disclosure.** Wording varies from confidentiality for at least 90 days (WHO) to "at the reporter and Paytm's discretion" and prior written consent (ACT).
  None grants a disclosure right; none was inferred.

## 7. Pilot observations required by the protocol (section 9)

- **Time spent:** not measured (AI-assisted).
- **Hard fields:** acknowledgements (S1, S2), response targets (S7), disclosure enums (S11), recognition commitment (S8, S9, S19), anything that needs a testing mode (S4).
- **Fields the schema lacked:** S4 to S6, S12, S13, S15, S17.
- **Rubric profile versus the researcher's judgement:** cannot be assessed until a human verifies at least one record. The original prose drafts carried
  priority judgements ("high-priority", "strong candidate"); those were removed from the records.
