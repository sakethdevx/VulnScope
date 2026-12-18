# Phase 0 pilot findings (working notes, v0)

Status: **working notes for the pilot review.** Nothing here changes the
[schema](schemas/organisation.md), the [rubric](recognition-scoring.md) or the
[research protocol](organisation-research-protocol.md). They are inputs to the revision that closes Phase 0
(protocol section 9). Written 2026-12-18.

## 1. What was done

Five organisations chosen by the researcher were drafted as prose and then converted to schema-shaped YAML
records, all `status: draft`, none verified:

| Record | Official pages read (AI-assisted) | State |
|---|---|---|
| [who.yaml](../research/organisations/who.yaml) | policy page; researcher list (read was truncated) | draft |
| [impactguru.yaml](../research/organisations/impactguru.yaml) | bug-bounty page | draft |
| [zepto.yaml](../research/organisations/zepto.yaml) | **none: page returned an empty HTTP 202** | draft, almost entirely unknown |
| [paytm.yaml](../research/organisations/paytm.yaml) | programme page; Hall of Fame page | draft |
| [act-fibernet.yaml](../research/organisations/act-fibernet.yaml) | bug-bounty page | draft |

The original prose drafts (`*.md` in the same directory) were left unchanged.

**How the pages were read.** Each cited URL was fetched once through an AI fetch tool, with no other
page, link or path followed, no login and no contact. Every quote in the YAML records is therefore AI-read and
**must be re-checked by a human** against the live page before anything can be verified. Where a field says
`unknown` or `[]` for a page that was read, it means "not found by the AI read or not assessed", **not** `absent`.

## 2. Corrections made when converting the prose drafts

| Org | Original draft | Record now |
|---|---|---|
| WHO | "listing is at WHO's discretion"; "PGP required" | page says "(at their discretion)" (whose is ambiguous) and "should" use PGP; anonymity opt-out recorded |
| ImpactGuru | Hall of Fame quote with "also a"; reward dependency unstated | quote as read ("an honourable mention"); certificate and Hall of Fame depend on a discretionary reward; separate Hall of Fame URL noted as unread |
| Zepto | asset list, contact, exclusions, recognition | not carried: no page read supports them |
| Paytm | "may ask" to test remediation; reporting via "the portal" | page says the reporter *agrees* to it; reporting route not on the cited page; certificate tiers and UPI-only payment added |
| ACT Fibernet | recognition `unknown`, no bounty established | page promises a bounty with a schedule **and** says it is not obliged to pay; both preserved; safe harbour recorded (the draft listed it as unknown) |

## 3. Schema gaps found (for the schema revision)

| # | Gap | Seen in |
|---|---|---|
| S1 | `prior_acknowledgements.published_on` needs a full date; some lists give only a year heading | Paytm |
| S2 | `subject` is required, but a list can show names with no subject; `credited_as` is required although names are personal data, so `unknown` was used for WHO | Paytm, WHO |
| S3 | `retrieved_on` is a required date, but there is no way to say "attempted, page unreadable". `retrieved_on: null` was used (a deliberate deviation) and `policy_sources: []` | Zepto |
| S4 | `permitted_assets.mode` has only `whitebox` / `blackbox`; no `unspecified` | WHO, ACT |
| S5 | No field for explicitly excluded assets (sandbox, staging, other entities' systems); they were squeezed into `prohibited_activities` | ImpactGuru, Paytm, ACT |
| S6 | `prohibited_activities` mixes activities with excluded *report types* (e.g. "automated scanner-generated reports") | WHO, Paytm |
| S7 | Response targets have no unit (working days) or best-effort flag, and "inputs within 5 working days" does not map to ack, triage or fix | ACT, ImpactGuru |
| S8 | A recognition mechanism can depend on another discretionary one (certificate and Hall of Fame "along with" a discretionary reward); one `commitment` value cannot express it | ImpactGuru |
| S9 | Contradictory statements about the same mechanism inside one document; the protocol's conflict rule covers scope and permission only, and the rubric does not say which entry A6 should use | ACT |
| S10 | Ambiguous discretion wording ("listed (at their discretion)") | WHO |
| S11 | `public_disclosure_permitted` and `disclosure_window_days` do not fit "confidential for at least 90 days" (a minimum, not a window) or "only with prior written consent"; left `unknown` | WHO, ACT, Paytm, ImpactGuru |
| S12 | No place for researcher-eligibility conditions (age, employer approval, offence record, UPI payment, declarations); recorded only in notes | ACT, WHO, Paytm, ImpactGuru |
| S13 | No structured reward data (amounts, currency, payment method) and no certificate tiers (relevant to rubric A3); free text only | Paytm, ACT |
| S14 | `kind` has no value for an intergovernmental agency (`other` used) | WHO |
| S15 | No way to record pages known to matter but not yet read (separate Hall of Fame, scope, report, VDP pages); notes only | ImpactGuru, Paytm, ACT |
| S16 | Obfuscated contact address (email-protection script): `address_or_url: unknown` used | ImpactGuru |

## 4. Protocol gaps and tensions

- **P1. AI-assisted reading.** Protocol 0.2 says no automated collection and a human reads each page; section 4 allows
  `prepared_with_ai`. This pilot used single AI-assisted page reads. Decide whether that is allowed, and how it should be recorded.
- **P2. "Not found" by an AI reader.** The protocol allows `absent`/`false` only after a complete human read. It does not
  say how an AI-assisted pass should record "I looked and saw nothing". These records use `unknown` plus a note.
- **P3. Unreadable or truncated pages.** Client-rendered pages (Zepto) and long pages (WHO researcher list) are not covered.
- **P4. Prose first.** The prose drafts did not follow the protocol (YAML, per-claim sources and dates). The protocol
  could say that prose notes are not records.
- **P5. Quote integrity.** Several prose "excerpts" were headings, fragments or slightly different from the page. A
  checklist item "quote is a contiguous verbatim copy" would catch this.
- **P6. Test coverage.** `tests/test_docs_consistency.py` only checks that a record is not verified without a human. Nothing
  yet checks the records against the schema; this was done by a one-off script (see the session report).

## 5. Conflicts between policies and VulnScope's design (decisions for the owner)

These are not schema problems. They affect whether these organisations are suitable at all.

- **D1. Automation.** The WHO, ImpactGuru and Paytm policies exclude or prohibit automated tools or scanner reports (ACT: none
  found; Zepto: unread). VulnScope's discovery stage must not be pointed at them.
- **D2. Evidence retention.** Paytm: "Researchers must destroy all artifacts created to document vulnerabilities." VulnScope
  requires evidence for a finding to advance. Paytm's "must not proceed further" after system access and the
  non-exploitation language reported in the original Zepto draft (unverified) may also limit the evidence that can be collected.
- **D3. No white-box target.** All five are company or agency web and mobile services, so every permitted asset is `blackbox`
  and nothing found permits source or binary analysis. The README suggested a mix that includes open-source projects with
  `SECURITY.md` and published advisories; the pilot set has none.
- **D4. Rubric consequence (reading, not a score).** Under the rubric, C2 (source analysis plus safe harbour) and C5 (no
  production testing) cannot be earned for these programmes, and C4 is unknown, so C raw is at most C1 + C3 = 45 against the default
  gate of 50. Even fully verified, none of the five would pass the default shortlist gate. The rubric may be behaving as intended;
  that should be confirmed deliberately.

## 6. Unresolved fields by record

All five: `verification.*` (human only), safe harbour except ACT, `requires_nda`, `requires_account_or_platform`,
`coordinated_disclosure`, `disclosure_window_days`, `public_disclosure_permitted`, response targets, blockers,
`responsiveness_evidence`, `content_sha256`, and a human re-check of every quote.

- **WHO:** PGP fingerprint (printed on the page; copy by hand); handles for prior acknowledgements; remaining list entries (read was
  truncated; one date had no year); exact asset set; independent corroboration.
- **ImpactGuru:** contact address; the separate Hall of Fame page and any acknowledgements; whether the test portal still works;
  mobile app identifiers; legal terms; policy date.
- **Zepto:** everything. The page must be read in a browser first.
- **Paytm:** the /scope and /report pages; Hall of Fame entry handles; whether the programme domain is operated by Paytm; the
  rules bullets that were only paraphrased (privacy, social engineering, DDoS, physical attacks).
- **ACT Fibernet:** which bounty statement governs; the second copy of the Vulnerability Disclosure Policy at the linked URL;
  asset scope; the "CSIRT member will review" claim from the original draft; the researcher's own eligibility.

## 7. Pilot observations required by the protocol (section 9)

- **Time spent:** not measured (AI-assisted).
- **Hard fields:** acknowledgements (S1, S2), response targets (S7), disclosure enums (S11), recognition commitment (S8, S9).
- **Fields the schema lacked:** S4 to S6, S12, S13, S15.
- **Rubric profile versus the researcher's judgement:** cannot be assessed until a human verifies at least one record. The
  original prose drafts carried priority judgements ("high-priority", "strong candidate"); those were removed from the records.
