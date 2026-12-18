# Organisation research protocol (v0.1)

How to research one organisation's disclosure and recognition practices **manually**, from public sources, producing
a record that follows [the schema](schemas/organisation.md). This is the Phase 0 pilot procedure; it is revised after the pilot.

## 0. Ground rules (never skipped)

1. **Passive and public only.** Read pages a normal visitor can open without logging in. Do not contact the organisation,
   submit forms, create accounts, probe URLs, guess hidden paths, or run any tool against its systems. Viewing a
   linked policy page, `SECURITY.md`, or the standard published `security.txt` is fine.
2. **No automated collection in Phase 0.** No scripts or crawlers. A human reads each page in a browser.
3. **The researcher chooses the organisation.** No scoring or tool picks targets. A record is research data, not authorisation.
4. **Nothing is invented.** If you did not see it, it is `unknown`. If an assistant (including an AI) suggests a fact,
   treat it as an unverified lead and check it yourself.
5. **A human verifies.** No record becomes `verified` without the human completing section 7.
6. **Minimal personal data.** Record published handles and URLs only; do not profile individuals.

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

## 2. Procedure

1. **Create the record.** Copy the template from [`research/organisations/README.md`](../research/organisations/README.md)
   to `research/organisations/<id>.yaml`. `<id>` is a lowercase slug and equals `identity.id`. Leave
   `verification.status: draft`.
2. **Identity.** Fill `identity`. Set `ecosystems` from what the organisation actually ships; leave `[]` if unclear.
3. **Locate policy sources.** Find the official disclosure policy and any programme page. For each page you will rely on, add a
   `policy_sources` entry with `url`, today's date as `retrieved_on`, and optionally `content_sha256`
   (save the text you read to a **git-ignored** local file and run `shasum -a 256 <file>`; skip if the page is dynamic).
4. **Read each policy page end to end** before writing any `absent`/`false`. Note headings you might otherwise skip
   (scope, out-of-scope, safe harbour, rewards, disclosure, FAQ).
5. **Disclosure policy.** Fill each field. `safe_harbour` is `explicit`/`implied` only with a `safe_harbour_quote`;
   `absent` only after a complete read; otherwise `unknown`.
6. **Recognition mechanisms.** One entry per mechanism the policy mentions (credit, hall of fame, CVE credit, bounty, swag,
   ...). Choose `commitment`:
   `explicit` (written, unconditional or clearly conditional), `discretionary` ("may", "at our discretion"),
   `absent` (policy read in full; not offered), `unknown`. Copy a short verbatim `quote` for explicit/discretionary.
7. **Permitted assets and prohibited activities.** Quote the policy. Open-source repositories listed in scope go under
   `permitted_assets` with `mode: whitebox`. If scope is vague, record what is stated and add a note; do not extend it.
8. **Reporting.** Record every channel, whether it is private/encrypted, required report content and published response targets
   (`unknown` when not stated).
9. **Prior acknowledgements.** Visit the organisation's own acknowledgements page and recent advisories. Record up to ~10 most recent
   external acknowledgements (the rubric saturates at 10): URL, `published_on`, handle **as published**, subject. Then look for the same
   credit in an independent database (GHSA/OSV/NVD) and set `independent` accordingly (`unknown` if you did not check).
   Do not record private individuals beyond what is published.
10. **Responsiveness evidence (optional).** Only objective, public data (advisory timelines, platform statistics).
11. **Blockers.** Add any blocker found (policy forbids source analysis, NDA before research, independent researchers excluded,
    nothing lawfully testable, policy contradicts itself on scope). Quote and cite it.
12. **Notes.** Record what you checked, what you could not determine, and any conflicts (section 3).
13. **Self-review** with section 6, then, if everything holds, perform section 7.

## 3. Handling conflicting sources

Never resolve a conflict by assumption, and never by asking the organisation (no contact in Phase 0).

| Situation | Handling |
|---|---|
| Two official documents disagree (e.g. `SECURITY.md` vs platform programme page) | Record both with their dates. For scope or permission, use the **more restrictive** reading. Add a `policy-contradicts-itself` blocker quoting both and describe it in `notes`. |
| Same document changed between visits | Restart the record: update `retrieved_on`, re-read from the top, re-check every quote. |
| Official page vs third-party claim | Official page wins; the third-party claim is not recorded. |
| Recognition promise on one page, practice contradicts it (no credits ever seen) | Record the promise as `commitment`, the observation as (lack of) `prior_acknowledgements`, and mention it in `notes`. The rubric's separate dimensions A and B exist for exactly this case. |
| Dates unclear or page undated | Record `retrieved_on`; use `unknown` for anything dependent on the policy date; note it. |
| Cannot determine which policy applies | `unknown` for the dependent fields and add a `blocker`. A human decides later. |

## 4. Evidence recording rules

- Every non-trivial claim has `source_url`, `retrieved_on`, and (for commitments, scope, safe harbour, prohibitions, blockers) a verbatim `quote`.
- Quotes are 1-2 sentences, copied exactly, `[...]` for omissions. Do not paraphrase inside a quote.
- One fact per entry; do not merge several mechanisms into one.
- Dates are ISO `YYYY-MM-DD`. Tri-state fields use `true` / `false` / `unknown`, never `yes`/`no`.
- Use `unknown` for "not assessed"; use `absent`/`false` only for "read in full and not there"; use `null` only where the schema says *nullable*.
- Full page snapshots (if you keep any) go in the git-ignored `data/` directory, never in the repository.
- Set `prepared_with_ai: true` if an AI assistant helped gather or draft anything, and then re-check **every** quote against the live page yourself.

## 5. Staleness and re-verification

A `verified` record becomes **stale** `max_age_days` (default 180) after `verified_on`, or immediately if you learn the policy changed.
Re-verification repeats sections 2-7 for changed pages and updates `verified_on`. Stale records are not scoreable.

## 6. Review checklist

Copy this into your review notes and tick each item before verifying.

- [ ] Every page I relied on is listed in `policy_sources` with a working URL and `retrieved_on`.
- [ ] I read each of those pages end to end (including scope, exclusions, safe harbour, rewards, disclosure).
- [ ] Every `explicit`/`discretionary` commitment has a verbatim quote and source URL, and I re-checked each quote against the live page.
- [ ] Every `absent` / `false` was recorded only after a complete read; everything else I did not check is `unknown`.
- [ ] No tri-state field uses `yes`/`no`/`null`; enums use only allowed values.
- [ ] `permitted_assets` and `prohibited_activities` match the policy's wording; I did not widen scope.
- [ ] Prior acknowledgements are real, public, dated, handle-as-published, and `independent` reflects what I actually checked.
- [ ] Conflicts and uncertainties are in `notes`; blockers (if any) are quoted and cited.
- [ ] No private, leaked, logged-in or social-media-only source was used; nobody was contacted; nothing was tested.
- [ ] `prepared_with_ai` is accurate.
- [ ] Nothing in the record is invented.

## 7. Verification rules

A record may be marked `verified` only when **all** hold:

1. A human (not an AI or script) completed the section 6 checklist.
2. `verified_by` is that human's identifier and `verified_on` is the day they last read the current policy end to end.
3. The record validates against the schema (from Phase 1b onward; by eye until then).
4. The human changed `status` themselves. Assistants must never set `verified`, `verified_by` or `verified_on`.

Anything else stays `draft`. Verification is per record and time-boxed; it never authorises testing and never replaces a scope manifest.

## 8. After verification

The record can be scored (Phase 1b) and appear on the researcher's *reading list*. Choosing to pursue an organisation still requires
a separate human review of its policy and scope, and a scope manifest, before any analysis of its software.

## 9. Pilot notes

For the Phase 0 pilot (5-10 organisations chosen by the researcher), also record, per organisation: time spent, fields that were hard to fill,
fields the schema lacked, and whether the draft rubric profile matched your own judgement. These drive the schema/rubric revision that
closes Phase 0.
