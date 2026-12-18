# Organisation research protocol (v0.2)

How to research one organisation's disclosure and recognition practices from public sources, producing
a record that follows [the schema](schemas/organisation.md) (v0.2). This is the Phase 0 pilot procedure; it is revised after the pilot.

| Protocol version | Change |
|---|---|
| 0.1 | Initial draft. |
| 0.2 | Phase 0 pilot revision: AI-assisted work is permitted under stated limits (section 1a); source retrieval states; `human_read_on` as the human-reading gate; stricter quote rules; reader errors separated from policy changes (section 3 and the correction log, section 10); conditional and conflicting commitments; ambiguous wording; prose notes are not records. |

## 0. Ground rules (never skipped)

1. **Passive and public only.** Read pages a normal visitor can open without logging in. Do not contact the organisation,
   submit forms, create accounts, probe URLs, guess hidden paths, or run any tool against its systems. Viewing a
   linked policy page, `SECURITY.md`, or the standard published `security.txt` is fine.
2. **No crawling or bulk collection.** No scripts that fetch many pages, follow links or enumerate paths. Reading a page you
   have chosen is fine, whether you read it in a browser or an AI assistant fetches that one page under section 1a.
3. **The researcher chooses the organisation.** No scoring or tool picks targets. A record is research data, not authorisation.
4. **Nothing is invented.** If you did not see it, it is `unknown`. If an assistant (including an AI) suggests a fact,
   treat it as an unverified lead and check it yourself.
5. **A human verifies.** No record becomes `verified` without the human completing section 7.
6. **Minimal personal data.** Record published handles and URLs only; do not profile individuals.
7. **Credentials are never copied.** If an official page displays a shared login, token or similar, do not copy, record, use or visit what it unlocks.

## 1. Acceptable sources

| Tier | Source | Use for |
|---|---|---|
| 1 - official | The organisation's own security policy page, `SECURITY.md` in its official repository, published `security.txt` | Disclosure policy, commitments, scope, prohibited activities, channels |
| 1 - official | The organisation's programme page on a disclosure platform (HackerOne, Bugcrowd, Intigriti, etc.) that the organisation itself runs | Scope, rules, rewards, response targets |
| 1 - official | The organisation's own published advisories, hall-of-fame or acknowledgements page, release notes | Prior acknowledgements, responsiveness |
| 2 - corroboration | Independent databases that carry credits and dates: GitHub Security Advisories, OSV, NVD / CVE records | `independent: true` acknowledgements; timeline evidence |
| 3 - context only | Web archive snapshots (for dates), the organisation's blog posts | Dating a policy; never the sole basis for a commitment |

**Not acceptable as a basis for any field:** social media or chat posts, forum threads, third-party blogs or
write-ups, hearsay, screenshots without a URL, leaked or private documents, anything behind a login, and AI-generated
summaries (an AI may point you to a page, but the page is the source).

Prefer stable links: for GitHub files use a commit-pinned URL (`.../blob/<commit-sha>/SECURITY.md`) so the evidence can't silently change.

## 1a. AI-assisted work

An AI assistant may help. It is a tool for finding and drafting, not a source and not a verifier.

**Permitted**
- Fetch and read **single, public, read-only pages that the researcher named** (or that the researcher approved after the assistant pointed to them as linked from an official page). One fetch per page per pass.
- Draft record fields from the text it actually retrieved; compare an existing record with the page text (a reconciliation pass); list what it could not read.
- Say what it did not find, as a lead.

**Not permitted**
- Crawling, following links without approval, opening forms or report pages in a way that submits anything, logging in, using or copying a credential, or touching an organisation's systems.
- Setting `verified_by`, `verified_on` or `human_read_on`, or marking a record `verified`.
- Recording `absent` or `false` because it "found nothing". An AI "not found" is recorded as `unknown` with a note; only a human's complete read can establish `absent`/`false`.
- Treating a tool's summary of text it did not retrieve as evidence. Anything an assistant reports from a truncated read is limited to the portion actually retrieved.
- Presenting a paraphrase as a quote, or a fragment as a complete sentence.

**Always**
- Set `verification.prepared_with_ai: true` if an assistant found, read, drafted or checked anything.
- Record how each source was obtained (section 2, step 3): `read_complete`, `read_partial` (truncated or partly read; say how much in `retrieval_note`), `unreadable` (attempted, no usable text, e.g. an empty response), or `not_attempted`.
- Treat every assistant-reported quote as **provisional** until a human has read the source (section 7). The assistant's own re-check of a quote is not a human check and never sets `human_read_on`.
- Never claim "most recent", "all" or "none" from a partial read, a list of unknown sort order, or a page that may be script-rendered.

## 2. Procedure

1. **Create the record.** Copy the template from [`research/organisations/README.md`](../research/organisations/README.md)
   to `research/organisations/<id>.yaml`. `<id>` is a lowercase slug and equals `identity.id`. Keep `schema_version: "0.2"` and
   `verification.status: draft`. A prose note is not a record; do not leave findings only in prose.
2. **Identity.** Fill `identity`. Set `ecosystems` from what the organisation actually ships; leave `[]` if unclear.
3. **Inventory the policy sources.** Find the official disclosure policy and any programme, scope, report, hall-of-fame, terms and key pages.
   For each, add a `policy_sources` entry with `url` and a `retrieval_status`. Set `attempted_on` and `retrieved_on` honestly:
   an unreadable page has an attempt date and no retrieval date. Pages you know matter but have not opened are `not_attempted`, with a note.
   Optionally add `content_sha256` (save the text you read to a **git-ignored** local file and run `shasum -a 256 <file>`; skip if the page is dynamic).
   Leave `human_read_on: null` until a human has read the page.
4. **Read each source end to end** before writing any `absent`/`false`. Note headings you might otherwise skip
   (scope, out-of-scope, safe harbour, rewards, disclosure, eligibility, FAQ).
5. **Disclosure policy.** Fill each field. `safe_harbour` is `explicit`/`implied` only with a `safe_harbour_quote`;
   `absent` only after a complete human read; otherwise `unknown`. Map `public_disclosure_permitted` using the schema's definitions and do not infer a release condition the policy does not state.
6. **Recognition mechanisms.** One entry per mechanism and per statement (give each an `id`). Choose `commitment`:
   `explicit` (written, unconditional or clearly conditional), `discretionary` ("may", "at our discretion"),
   `absent` (policy read in full by a human; not offered), `unknown`. Copy a short verbatim `quote` for explicit/discretionary.
   - If one promise is conditional on another ("along with a reward"), keep `commitment` as the statement's own wording and set `depends_on`.
   - If statements about the same mechanism disagree, record each as its own entry and list each in the others' `conflicts_with`.
   - Never pick the more favourable reading. The effective commitment is computed (see the schema); you do not adjust `commitment` yourself.
7. **Assets, exclusions and prohibited activities.** Quote the policy. Put what is in scope under `permitted_assets`, using `mode: whitebox` or
   `blackbox` **only where the policy's words state that method**; otherwise `unspecified`. Open-source repositories listed in scope with source analysis
   welcomed are `whitebox`. Put what the policy places out of scope (assets, environments, report types) under `exclusions`, and things the reporter must not do under
   `prohibited_activities`. If scope is vague, record what is stated and add a note; do not extend it.
8. **Eligibility.** Record conditions on who may take part or be rewarded under `eligibility_conditions`. They are for you to judge about yourself; no tool evaluates them.
9. **Reporting.** Set `channels_status`: `listed` with every published channel; `none_published` only after a complete human read (and add a `no-reporting-channel` blocker);
   otherwise `unassessed` with `channels: []`. For a web form, record its field labels in `expected_content`. Record response times as plain days in `response_targets`
   only when the unit is days and the stage is clear; everything else (working days, "we will try", advice about when to follow up) goes in `response_statements`.
10. **Prior acknowledgements.** Visit the organisation's own acknowledgements page and recent advisories. Record up to ~10 most recent
    external acknowledgements (the rubric saturates at 10): URL, the exact day as `published_on`, or the period as shown in `published_period` when only a year or quarter is shown,
    handle **as published** (or `unknown`), subject if shown. Then look for the same
    credit in an independent database (GHSA/OSV/NVD) and set `independent` accordingly (`unknown` if you did not check). Do not record private individuals beyond what is published.
11. **Responsiveness evidence (optional).** Only objective, public data (advisory timelines, platform statistics).
12. **Blockers.** Add any blocker found (policy forbids source analysis, NDA before research, independent researchers excluded,
    nothing lawfully testable, policy contradicts itself on scope, no channel published). Quote and cite it.
13. **Notes.** Record what you checked, what you could not determine, and any conflicts (section 3). Keep earlier notes; add to them.
14. **Self-review** with section 6, then, if everything holds, perform section 7.

## 3. Handling conflicting sources, ambiguity and mistakes

Never resolve a conflict by assumption, and never by asking the organisation (no contact in Phase 0).

| Situation | Handling |
|---|---|
| Two official documents disagree (e.g. `SECURITY.md` vs platform programme page) | Record both with their dates. For scope or permission, use the **more restrictive** reading. Add a `policy-contradicts-itself` blocker quoting both and describe it in `notes`. |
| The same page, or one document, makes statements about one mechanism that disagree (e.g. "we will award a bounty" and "we are not obliged to pay") | One entry per statement, each listing the others in `conflicts_with`. The effective commitment is the weakest. Do not choose between them. |
| One promise depends on another discretionary one | `depends_on` (see step 6). |
| Wording is ambiguous (e.g. "listed (at their discretion)": whose discretion?) | Quote it, write the plausible readings in `conditions`, and take the **weaker** plausible reading until a human resolves it. Never the favourable one. |
| The **page changed** between visits (the source itself is different) | Policy change: restart the record's affected sections, update `retrieved_on`, re-read from the top, re-check every quote, and log it (section 10). A verified record becomes stale and a human decides about re-verifying. |
| The **record was wrong** (an earlier reading misstated, truncated or missed what the same source said) | Reader error: correct the field, keep the old text in `correction_log`, re-check neighbouring fields from the same source. It is not a policy change and does not by itself restart the record, but a verified record needs a human to re-read the affected source before it stays verified. |
| You cannot tell which of the two it is | Log it as `undetermined`. Do not guess. Resolve it only with evidence (a differing hash, a stated revision date, an archive snapshot a human compared). |
| Official page vs third-party claim | Official page wins; the third-party claim is not recorded. |
| Recognition promise on one page, practice contradicts it (no credits ever seen) | Record the promise as `commitment`, the observation as (lack of) `prior_acknowledgements`, and mention it in `notes`. The rubric's separate dimensions A and B exist for exactly this case. |
| Dates unclear or page undated | Record `retrieved_on`; use `unknown` for anything dependent on the policy date; note it. |
| Cannot determine which policy applies | `unknown` for the dependent fields and add a `blocker`. A human decides later. |
| A page cannot be read (empty, blocked, script-rendered) or only partly read | `unreadable` / `read_partial` with a `retrieval_note`; every dependent field stays `unknown` and carries no quote from it. A human reading it later updates the source entry first. |

## 4. Evidence recording rules

- Every non-trivial claim has `source_url`, `retrieved_on`, and (for commitments, scope, safe harbour, prohibitions, exclusions, eligibility, blockers) a verbatim `quote`.
- A quote is copied **contiguously** from retrieved text, 1-2 sentences. It is a **complete sentence**, or it ends with `[...]` where the sentence continues; `[...]` marks an omission inside it. Do not paraphrase inside a quote.
  A heading or a list item may stand as a quote if it is quoted whole.
- If the same page words one promise two different ways, one wording is the `quote`; give the other in `conditions` and say which section each comes from. Do not blend them.
- Tools may normalise apostrophes and dashes. Note it in `verification.notes` when quotes came through a tool; a human re-check settles the exact characters.
- A quote may cite only a source whose `retrieval_status` is `read_complete` or `read_partial`, and for `read_partial` only text from the part actually read.
- One fact per entry; do not merge several mechanisms into one.
- Dates are ISO `YYYY-MM-DD`. Tri-state fields use `true` / `false` / `unknown`, never `yes`/`no`.
- Use `unknown` for "not assessed"; use `absent`/`false` only for "a human read it in full and it is not there"; use `null` only where the schema says *nullable*.
- Full page snapshots (if you keep any) go in the git-ignored `data/` directory, never in the repository.
- Set `prepared_with_ai: true` if an AI assistant helped gather, read or draft anything, and then have a human re-check **every** quote against the live page.

## 5. Staleness and re-verification

A `verified` record becomes **stale** `max_age_days` (default 180) after `verified_on`, or immediately if you learn the policy changed (a `policy_change` correction).
Re-verification repeats sections 2-7 for changed pages and updates `verified_on` and `human_read_on`. Stale records are not scoreable.

## 6. Review checklist

Copy this into your review notes and tick each item before verifying.

- [ ] Every page I relied on is listed in `policy_sources` with a working URL and an honest `retrieval_status`.
- [ ] I read each of those pages end to end myself (including scope, exclusions, safe harbour, rewards, disclosure, eligibility), and set `human_read_on` for each.
- [ ] No source I rely on is `read_partial`, `unreadable` or `not_attempted`; if one was, I read it and updated its entry first.
- [ ] Every `explicit`/`discretionary` commitment has a verbatim quote and source URL, and I re-checked each quote against the live page.
- [ ] Every quote is contiguous, and either a complete sentence or ends in `[...]`; none is a heading or paraphrase presented as a sentence.
- [ ] Every `absent` / `false` was recorded only after a complete read; everything else I did not check is `unknown`.
- [ ] No tri-state field uses `yes`/`no`/`null`; enums use only allowed values.
- [ ] `permitted_assets`, `exclusions` and `prohibited_activities` match the policy's wording; I did not widen scope, and `mode` is `whitebox`/`blackbox` only where the policy states that method.
- [ ] `depends_on` and `conflicts_with` name existing ids; no dependency cycle; conflicts are declared on both sides.
- [ ] Prior acknowledgements are real, public, dated or period-dated, handle-as-published, and `independent` reflects what I actually checked.
- [ ] `reporting.channels_status` says what I actually know.
- [ ] Conflicts and uncertainties are in `notes`; blockers (if any) are quoted and cited; every correction is in `correction_log` with the right `kind`.
- [ ] No private, leaked, logged-in or social-media-only source was used; no credential was copied or used; nobody was contacted; nothing was tested.
- [ ] `prepared_with_ai` is accurate.
- [ ] Nothing in the record is invented.

## 7. Verification rules

A record may be marked `verified` only when **all** hold:

1. A human (not an AI or script) completed the section 6 checklist.
2. For **every** source that any claim cites, a human read its content and set `human_read_on`; the source is `read_complete`. AI quote-checking, an AI report or tool output is not a human reading and never qualifies, even when the AI checked every quote.
3. `verified_by` is that human's identifier and `verified_on` is the day they last read the current policy end to end (not earlier than any `human_read_on`).
4. The record validates against the schema (from Phase 1b onward; by eye until then).
5. The human changed `status` themselves. Assistants must never set `verified`, `verified_by`, `verified_on` or `human_read_on`.

Anything else stays `draft`. Verification is per record and time-boxed; it never authorises testing and never replaces a scope manifest.

## 8. After verification

The record can be scored (Phase 1b) and appear on the researcher's *reading list*. Choosing to pursue an organisation still requires
a separate human review of its policy and scope, and a scope manifest, before any analysis of its software. A record whose assets are `unspecified`
supports a reading list only; the human chooses a manifest mode from the policy's own words.

## 9. Pilot notes

For the Phase 0 pilot (5-10 organisations chosen by the researcher), also record, per organisation: time spent, fields that were hard to fill,
fields the schema lacked, and whether the draft rubric profile matched your own judgement. These drive the schema/rubric revision that
closes Phase 0. Gaps found are kept in [the pilot findings](phase0-pilot-findings.md), where each item stays listed until it is resolved or deliberately deferred.

## 10. Correction log

`correction_log` is an **append-only** record of changes to what a record says about a source. Never edit or delete an entry; answer a wrong one with a new entry.

- **`reader_error`**: the record misstated what the source said, and the source did not change. `evidence` says what shows the earlier statement was wrong (for example, the source's text, which was in place at the time, says otherwise, or the earlier statement matches no retrieved text).
- **`policy_change`**: the source itself changed. `evidence` says what shows it: a differing `content_sha256` for the same URL, a stated revision date, or an archive snapshot a human compared.
- **`undetermined`**: a difference exists and the evidence cannot say which. This is the honest default; it is better than guessing.
- Dates: `logged_on` is the day you wrote the entry. `found_on` only when the discovery date is documented; otherwise `null`. Never invent a date.
- `found_by`: `ai_assisted_reconciliation` for an assistant's comparison; `human_review` only if a human did it. Do not claim a human review that did not happen.
- A reader error found in a **verified** record means a human must re-read the affected source before the record stays verified; a policy change makes it stale.
