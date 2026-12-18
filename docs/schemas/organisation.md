# Organisation record schema (v0.2, preliminary)

Status: **Phase 0 draft.** Used for *manual* research now (see
[the research protocol](../organisation-research-protocol.md)); becomes validated Pydantic models in
Phase 1b and database tables in Phase 2. Expect revisions after the pilot (see PROJECT_PLAN.md).

| Schema version | Change |
|---|---|
| 0.1 | Initial draft. |
| 0.2 | Phase 0 pilot revision. Adds `schema_version`; source retrieval states and `human_read_on`; the `unspecified` testing mode; `channels_status` and `response_statements`; `exclusions` and `eligibility_conditions`; mechanism `id`, `depends_on`, `conflicts_with` and `tiers`; period-dated acknowledgements; the `restricted` disclosure value; an append-only `correction_log`. Records written to v0.1 must be migrated; nothing is reinterpreted silently. |

An organisation record describes **what an organisation publicly says and does** about
vulnerability reports and researcher recognition. It is research data, **not an authorisation**.
Only a human-created scope manifest (see `scopes/example.scope.yaml`) authorises testing.

Records are YAML files, one per organisation: `research/organisations/<id>.yaml`. A complete,
fictional example is [`example.organisation.yaml`](example.organisation.yaml); a blank template is in
[`research/organisations/README.md`](../../research/organisations/README.md).

## Principles

1. **Public, official sources only.** Security policies, `SECURITY.md`, `security.txt`, programme pages,
   published advisories. No private emails, leaked documents, or authenticated areas.
2. **Every claim carries its source.** Each non-trivial field has `source_url`, `retrieved_on` and,
   for commitments, a short verbatim `quote`. A field with no source is `unknown`, never guessed.
3. **Unknown is not zero, and absent is not unknown.** `unknown` means *not assessed or not determinable*.
   `absent` / `false` means *the whole policy was read by a human and the thing is not there*. Record `absent`/`false` only
   after a complete human read.
4. **Human verification.** Records start as `draft`. Only a human who has read the policy sets
   `verification.status: verified`. Verified records go `stale` automatically after `max_age_days` (default 180).
5. **Minimal personal data.** Prior-acknowledgement entries record only what the organisation publicly
   published (handle as published, URL, date). No profiling of individuals.
6. **No contact.** Researching a record never involves contacting the organisation or touching its systems.
   Reading a public policy page is the extent of it.
7. **AI output is a lead, not evidence.** An AI assistant may help find, read and draft (see the protocol, section 1a), and then
   `prepared_with_ai` is `true`. A quote an AI reports is provisional until a **human has read the source content**
   (`human_read_on`). Assistants never set `verified_by`, `verified_on` or `human_read_on`.
8. **Record the state of knowledge, not only the facts.** A source can be read, partly read, unreadable or never opened; a channel
   list can be complete, empty because none exists, or not yet assessed. These are different states and have separate fields.

## Value conventions

These make records unambiguous for humans and mechanically checkable in Phase 1b.

| Kind | Allowed values | Notes |
|---|---|---|
| **Tri-state** | `true`, `false`, `unknown` | Lowercase, unquoted for the booleans. `unknown` is a plain string. **Never write `yes`, `no`, `on`, `off`, `y` or `n`**: YAML 1.1 parsers (including PyYAML) silently turn them into booleans, which is how this convention came about. Never `null`. |
| **Closed enum** | Listed per field, lowercase | No free-form values. Unlisted values are rejected. Enums never use `no`/`none`/`null` as a value. |
| **Number-or-unknown** | integer, or `unknown` | e.g. `disclosure_window_days`, response targets. |
| **Date** | ISO `YYYY-MM-DD` (unquoted) | `retrieved_on` is the day the page text was obtained. |
| **Nullable** | value or `null` | `null` means *not applicable / not yet set*. Allowed only where a field says **nullable**. |
| **List** | `[]` when empty | Lists are never `null`. For `recognition_mechanisms`, `prior_acknowledgements`, `permitted_assets` and `reporting.channels`, `[]` means "none recorded", **not** "the policy has none", unless the matching status field says so. |
| **Quote** | verbatim string, 1-2 sentences | Copied exactly from text a human or tool actually retrieved; a complete sentence, or ending in `[...]` where it stops mid-sentence; `[...]` for omissions. Short quotes only. Where the page words one promise two ways, one wording is the quote and the other goes in `conditions`. |
| **Slug** | lowercase letters, digits and single hyphens | e.g. `denial-of-service`. |
| **Schema version** | string `"0.2"` | Quoted so it is never read as a number. |

## Fields

Every field below must appear in a complete record. Tables list the name, type, whether the field is
required (**req**) and notes. `[]` marks a list of items.

### `schema_version`
| Field | Type | Req | Notes |
|---|---|---|---|
| `schema_version` | string | yes | The schema this record is written to. Currently `"0.2"`. A loader refuses a version it does not know |

### `identity`
| Field | Type | Req | Notes |
|---|---|---|---|
| `id` | slug | yes | Stable, lowercase, e.g. `example-org`; equals the file name |
| `name` | string | yes | |
| `kind` | enum | yes | `open-source-project`, `company`, `foundation`, `government`, `other` |
| `homepage` | url | yes | |
| `ecosystems` | list of strings | yes | Languages/ecosystems relevant to us (e.g. `python`); may be empty |

### `policy_sources` `[]`
An inventory of the official pages that matter, each with the state in which it was obtained. Basis for verification and change
detection. Pages known to matter but never opened are listed too, as `not_attempted`.
| Field | Type | Req | Notes |
|---|---|---|---|
| `kind` | enum | yes | `security_policy`, `security_txt`, `bounty_program`, `vdp_platform`, `advisory_feed`, `hall_of_fame`, `terms_document`, `pgp_key`, `other` |
| `url` | url | yes | Prefer a stable/permanent link (e.g. commit-pinned GitHub URL) |
| `retrieval_status` | enum | yes | `read_complete` (all text obtained), `read_partial` (part obtained; truncated, or only part read), `unreadable` (attempted; no usable text), `not_attempted` (known to matter, not opened) |
| `attempted_on` | date | nullable | Day of the most recent attempt to obtain the page. `null` only for `not_attempted` |
| `retrieved_on` | date | nullable | Day page text was obtained. `null` for `unreadable` and `not_attempted` |
| `retrieval_note` | text | nullable | Required for `read_partial`, `unreadable`: what was or was not obtained (e.g. "HTTP 202, 0 characters"; "about half read"). Recommended for `not_attempted` (why it matters) |
| `content_sha256` | string | nullable | Hash of the saved text you read, to detect later changes; optional |
| `human_read_on` | date | nullable | Day a **human** read this source's content in a browser or equivalent. **Human only**: an AI report, tool output or AI quote-checking never qualifies, and assistants never set it. `null` until a human has actually read it. Non-null only for `read_complete` / `read_partial` |

### `disclosure_policy`
| Field | Type | Req | Notes |
|---|---|---|---|
| `policy_url` | url | yes | |
| `coordinated_disclosure` | tri-state | yes | |
| `disclosure_window_days` | number-or-unknown | yes | A number only when the policy states a period after which the reporter may disclose. A minimum confidentiality period is **not** a window |
| `public_disclosure_permitted` | enum | yes | `permitted`, `conditional`, `restricted`, `forbidden`, `unknown`. See the definitions below |
| `safe_harbour` | enum | yes | `explicit`, `implied`, `absent`, `unknown` |
| `safe_harbour_quote` | quote | nullable | Required when `safe_harbour` is `explicit` or `implied` |
| `requires_nda` | tri-state | yes | |
| `requires_account_or_platform` | tri-state | yes | Must you register on a platform to report? |

**`public_disclosure_permitted` definitions** (the policy's own words decide; a human maps them, an assistant does not infer):
- `permitted`: the policy states the reporter may disclose publicly, without a further condition.
- `conditional`: the policy states a **release condition** under which the reporter may disclose (for example, after a fix is confirmed, or with written consent).
- `restricted`: the policy **explicitly restricts** the reporter's disclosure and states **no release condition**. A stated minimum
  period ("must remain confidential for at least 90 days") is a floor, not a release; disclosure does **not** become permitted after an assumed period, and
  nobody may infer it. Wording that leaves the decision to discretion without stating a condition is also `restricted`.
- `forbidden`: the policy prohibits public disclosure outright, in unqualified terms.
- `unknown`: not assessed, or the wording could not be mapped by the researcher.

For every purpose in this project `restricted`, `forbidden` and `unknown` mean the same thing: **no disclosure right is assumed.**

### `recognition_mechanisms` `[]`
What the organisation **commits** to. One entry per mechanism and per statement.
| Field | Type | Req | Notes |
|---|---|---|---|
| `id` | slug | yes | Unique within the record; used by `depends_on` and `conflicts_with` |
| `type` | enum | yes | `hall_of_fame`, `advisory_credit`, `cve_credit`, `acknowledgements_page`, `letter_of_recognition`, `swag`, `bounty`, `other` |
| `commitment` | enum | yes | What this statement says: `explicit` (written; unconditional or clearly conditional), `discretionary` ("may", "at our discretion"), `absent` (policy read in full by a human; not offered), `unknown`. Never adjusted for dependencies: see "Effective commitment" |
| `conditions` | text | nullable | e.g. "first reporter only", "valid and in-scope"; where the page words the promise two ways, the second wording |
| `depends_on` | list of ids | yes | `id`s of mechanisms this one is conditional on (e.g. a certificate "along with" a reward). `[]` when none |
| `conflicts_with` | list of ids | yes | `id`s of other mechanisms **of the same `type`** whose statements disagree with this one. Must be declared on both sides. `[]` when none |
| `tiers` | list of strings | yes | Levels exactly as printed (e.g. certificate levels). `[]` when none |
| `opt_out_of_credit` | tri-state | yes | Can the reporter choose anonymity? |
| `source_url` | url | yes | Required for every commitment value except `unknown`. Must name a `policy_sources` entry that is `read_complete` or `read_partial` whenever the entry has a quote |
| `quote` | quote | nullable | Required for `explicit` and `discretionary`; `null` for `absent`/`unknown` |
| `retrieved_on` | date | nullable | Required except when `commitment` is `unknown`, where it may be `null` (for example, the source was unreadable) |

### `prior_acknowledgements` `[]`
**Evidence that recognition actually happened**, kept separate from commitments.
| Field | Type | Req | Notes |
|---|---|---|---|
| `kind` | enum | yes | Same vocabulary as `recognition_mechanisms.type` |
| `url` | url | yes | The public page |
| `published_on` | date | nullable | An exact day, when the page shows one |
| `published_period` | mapping | nullable | When the page shows only a year, quarter or similar, the period instead. Exactly one of `published_on` / `published_period` is set. Items below |
| `as_printed` | string | yes | *(period)* The period text exactly as shown, e.g. `2026` |
| `starts_on` | date | yes | *(period)* First day of that period |
| `ends_on` | date | yes | *(period)* Last day of that period. May be later than today (a year heading still running) |
| `credited_as` | string | yes | Handle exactly as published; no profiling. `unknown` when the researcher chose not to capture it |
| `subject` | string | nullable | e.g. advisory id or vulnerability category as displayed; `null` when the page shows none |
| `independent` | tri-state | yes | `true` when corroborated outside the organisation's own page (e.g. GHSA/NVD credits) |
| `observed_on` | date | yes | When you saw it |

### `permitted_assets` `[]`
Assets the policy puts in scope. Open-source repositories with a public security policy are listed here too.
| Field | Type | Req | Notes |
|---|---|---|---|
| `asset` | string | yes | Repo URL, host pattern or product |
| `mode` | enum | yes | `whitebox`, `blackbox`, `unspecified`. See below |
| `quote` | quote | yes | |
| `source_url` | url | yes | |
| `notes` | text | nullable | |

**`unspecified`** means the asset is **listed as in scope, but the policy does not state a testing method**. It records scope and nothing
else: it **never grants permission** for source-code analysis, scanning or black-box testing, and it never becomes a manifest mode. Use
`whitebox` or `blackbox` only where the policy's own words state that method.

### `exclusions` `[]`
What the policy puts out of scope or declares ineligible. Feeds a human-written manifest's deny lists.
| Field | Type | Req | Notes |
|---|---|---|---|
| `kind` | enum | yes | `asset`, `environment` (staging, sandbox, QA), `report_type` (e.g. automated-scanner reports), `vulnerability_class` |
| `item` | string | yes | What is excluded, as printed or a slug-like label |
| `quote` | quote | yes | |
| `source_url` | url | yes | |
| `notes` | text | nullable | |

### `prohibited_activities` `[]`
Things the reporter must not **do**. Excluded assets and report types belong in `exclusions`. Feeds the manifest's `forbidden_actions`.
| Field | Type | Req | Notes |
|---|---|---|---|
| `activity` | slug | yes | e.g. `denial-of-service`, `social-engineering`, `testing-production-data`, `public-disclosure-before-fix` |
| `quote` | quote | yes | |
| `source_url` | url | yes | |

### `eligibility_conditions` `[]`
Conditions on **who** may take part or be rewarded. Never evaluated by a tool: the researcher checks their own eligibility.
| Field | Type | Req | Notes |
|---|---|---|---|
| `kind` | enum | yes | `age`, `employment`, `individual_only`, `first_reporter`, `declaration`, `prior_conduct`, `payment_method`, `other` |
| `quote` | quote | yes | |
| `source_url` | url | yes | |
| `notes` | text | nullable | |

### `reporting`
| Field | Type | Req | Notes |
|---|---|---|---|
| `channels_status` | enum | yes | `listed` (`channels` holds every published channel), `none_published` (a human read the policy in full and no channel is published; needs a `no-reporting-channel` blocker), `unassessed` (not determined; says nothing about whether a channel exists) |
| `channels` | list | yes | Items below. Non-empty when `listed`; `[]` when `none_published` or `unassessed` |
| `kind` | enum | yes | *(channel)* `email`, `form`, `platform`, `github-advisory`, `other` |
| `address_or_url` | string | yes | *(channel)* `unknown` when the channel exists but its address cannot be read (e.g. hidden by a script) |
| `encrypted` | tri-state | yes | *(channel)* Private/encrypted transport tied to **this channel** (PGP to this address, private advisory, platform). `unknown` when an encryption option is offered but the page does not say where it applies |
| `pgp_fingerprint` | string | nullable | Copied by a human from the page; an AI transcription is not trusted |
| `pgp_key_url` | url | nullable | Where the page links its public key, if it does. Also list it in `policy_sources` as `pgp_key` |
| `expected_content` | list of strings | yes | Required report fields as published (for a form, its labels); may be empty |
| `language` | string | yes | e.g. `en` |
| `response_targets` | mapping | yes | Items below. Plain days only |
| `ack_days` | number-or-unknown | yes | *(response target)* Published acknowledgement target, in days as printed; `unknown` when the unit is working days or the stage is unclear |
| `triage_days` | number-or-unknown | yes | *(response target)* Same rule |
| `fix_days` | number-or-unknown | yes | *(response target)* Same rule |
| `response_statements` | list | yes | Statements about response time that do not fit the scalars. Items below. `[]` when none. **Informational: not scored** |
| `stage` | enum | yes | *(statement)* `acknowledgement`, `triage`, `first_response`, `fix`, `unspecified` |
| `days` | number-or-unknown | yes | *(statement)* |
| `day_type` | enum | yes | *(statement)* `calendar`, `working`, `unspecified` |
| `strength` | enum | yes | *(statement)* `commitment`, `best_effort` ("we will try"), `advice` (guidance to the reporter, e.g. when to follow up) |
| `quote` | quote | yes | *(statement)* |
| `source_url` | url | yes | *(statement)* |

### `responsiveness_evidence` `[]`
Public, objective evidence of how reports are handled: platform statistics pages, advisory timelines
(`reported_on` -> `fixed_on`). May be empty.
| Field | Type | Req | Notes |
|---|---|---|---|
| `url` | url | yes | |
| `metric` | string | yes | e.g. `median_days_to_fix` |
| `value` | string | yes | |
| `observed_on` | date | yes | |

### `blockers` `[]`
Facts that keep the organisation off a shortlist until a human decides otherwise (policy forbids source
analysis, NDA required before testing, independent researchers excluded, no assets we can lawfully test,
policy contradicts itself on scope, no reporting channel published `no-reporting-channel`, ...). Usually empty. *(Item fields are exempt from the example-consistency
test because a sample blocker would make the example organisation misleading.)*
| Field | Type | Req | Notes |
|---|---|---|---|
| `code` | slug | yes | |
| `quote` | quote | yes | |
| `source_url` | url | yes | |
| `override` | mapping or null | nullable | `{by, on, reason}`; **human only** |

### `correction_log` `[]`
An **append-only** audit trail of changes to what a record says about a source. Entries are never edited or deleted; a wrong entry is
answered by a new one. Do not invent dates, reviews or evidence: where something is not documented, leave it `null`.
| Field | Type | Req | Notes |
|---|---|---|---|
| `logged_on` | date | yes | The day this entry was written |
| `found_on` | date | nullable | The day the difference was found, only where that is documented; otherwise `null` |
| `kind` | enum | yes | `reader_error` (the record misstated what the source said, and the source did not change), `policy_change` (the source itself changed), `undetermined` (a difference exists and the evidence cannot tell which) |
| `field` | string | yes | Dotted path of the field, e.g. `recognition_mechanisms.hall-of-fame.quote` |
| `was` | text | yes | What the record said (short) |
| `now` | text | yes | What it says now (short) |
| `found_by` | enum | yes | `ai_assisted_reconciliation`, `human_review`. Never claim `human_review` unless a human did it |
| `source_url` | url | nullable | The source concerned |
| `evidence` | text | nullable | What supports the `kind`. Required for `reader_error` (what shows the earlier statement was wrong) and `policy_change` (what shows the source changed: a differing `content_sha256`, a stated revision date, an archived snapshot compared by a human). May be `null` only for `undetermined` |

### `verification`
| Field | Type | Req | Notes |
|---|---|---|---|
| `status` | enum | yes | Stored: `draft` or `verified`. `stale` is **computed**, never stored |
| `verified_by` | string | nullable | Human researcher identifier. `null` while `draft`. Never an automated actor |
| `verified_on` | date | nullable | Day the human last read the *current* policy end to end. `null` while `draft`. Not earlier than any `human_read_on` |
| `max_age_days` | integer | yes | Default `180` |
| `next_review_due` | date | nullable | Derived (`verified_on + max_age_days`); informational |
| `prepared_with_ai` | tri-state | yes | Was an AI assistant used to find, read, draft or check any content? If `true`, a human must read every source behind a claim before the record can be verified |
| `notes` | text | nullable | What was checked, caveats, conflicts found, unresolved questions. Keep earlier notes; add, do not rewrite history |

### `score_snapshot` *(derived, never hand-edited, absent from hand-written records)*
Output of the recognition scoring rubric ([recognition-scoring.md](../recognition-scoring.md)): rubric version,
per-dimension raw points, assessed maximum and coverage, per-criterion contributions, blockers, computed date.
Stored only so results are reproducible and explainable. *(Exempt from the example-consistency test.)*

## Phase 1b validation requirements

Phase 1b implements these as Pydantic models plus a loader. Each rule needs a unit test (listed below).

1. **Closed models.** Unknown keys are rejected (`extra="forbid"`) so typos fail loudly. A stored `effective_commitment` key is therefore rejected.
2. **Tri-state type.** Accept exactly `True`, `False`, or the string `"unknown"` (strict; no coercion). Reject `null`,
   `"yes"`, `"no"`, `"true"`, `"false"`, `0`, `1`.
3. **Loader defends against YAML 1.1 aliasing.** PyYAML turns unquoted `yes/no/on/off/y/n` into booleans. The loader
   uses a `SafeLoader` subclass whose boolean resolver recognises **only** lowercase `true` and `false`; `yes`, `on`,
   etc. then arrive as strings and are rejected with the message "use true, false or unknown". (Alternative if a
   YAML 1.2 parser is chosen: the same strictness must be tested.)
4. **Enums are closed and lowercase.** Reject unlisted values, including `none`, `no`, `null`.
5. **Dates** parse as `date` (not datetime, not free strings). `retrieved_on`/`attempted_on`/`observed_on`/`verified_on`/`human_read_on`/`logged_on`/`found_on`/`starts_on` may not be in the future.
6. **Schema version.** `schema_version` must be present and known; the loader never guesses.
7. **Cross-field rules.**
   - `commitment` of `explicit` or `discretionary` requires `quote`, `source_url`, `retrieved_on`. `unknown` may have a `null` `retrieved_on`; `absent` and `unknown` require `quote: null`.
   - `safe_harbour` of `explicit` or `implied` requires `safe_harbour_quote`.
   - `status: verified` requires non-null `verified_by` and `verified_on`, at least one `policy_sources` entry, and every claim
     carrying `source_url` + `retrieved_on`.
   - `status: draft` forbids relying on the record in scoring (the scorer treats it as zero and flags it).
   - `verified_by` must not match an automated-actor marker (e.g. `ai`, `bot`, `system`, `claude`).
   - Stored `status` of `stale` is rejected; staleness is computed from `verified_on` + `max_age_days`.
   - `ecosystems`, `id` format; `id` equals the file name.
8. **Source retrieval.**
   - `read_complete` / `read_partial`: `attempted_on` and `retrieved_on` set; `read_partial` and `unreadable` require `retrieval_note`.
   - `unreadable`: `attempted_on` set, `retrieved_on` null. `not_attempted`: `attempted_on` and `retrieved_on` null.
   - `human_read_on` is non-null only for `read_complete` / `read_partial`.
   - Every claim with a quote cites a `url` that exists in `policy_sources` with a `read_*` status.
   - `verified` requires every source cited by any claim to be `read_complete` with a non-null `human_read_on`, and `verified_on` not earlier than any of them. A record with `prepared_with_ai: true` has no exception.
   - Nothing assigns `human_read_on` except a human edit; a tool or an `ai_assisted_reconciliation` log entry never does.
9. **Reporting.** `channels_status: listed` requires a non-empty `channels`; `none_published` and `unassessed` require `channels: []`; `none_published` also requires a blocker with code `no-reporting-channel`. Scalar response targets hold plain days only; anything else is a `response_statements` item.
10. **Acknowledgements.** Exactly one of `published_on` / `published_period`; `starts_on` is not after `ends_on`.
11. **Mechanism relationships** (see "Effective commitment" below). Each of these is a separate test:
    - `id` values are unique slugs within the record.
    - **Missing dependency IDs:** every id in `depends_on` or `conflicts_with` names an existing mechanism. The error names the entry and the missing id.
    - No self reference in either list.
    - **Circular dependencies:** `depends_on` has no cycle of any length. The error lists the cycle path.
    - `conflicts_with` is reciprocal (if A lists B, B lists A) and links only mechanisms of the same `type`.
    - An entry may not both depend on and conflict with the same id.
    - The computed effective commitment of every mechanism is never stronger than its stated commitment, any dependency's effective commitment, or any conflicting mechanism's stated commitment, whatever order the entries or ids are written in.
12. **Correction log.** Kinds are closed; `reader_error` and `policy_change` require `evidence`; `found_by: human_review` requires a non-null `verified_by` or a human-set `human_read_on` on a cited source; entries present in an earlier revision of the record are unchanged in a later one (append-only, checked against the previous git revision); for a verified record, a `policy_change` entry newer than `verified_on` makes the record stale.
13. **Required tests:** accepts the fictional example; rejects each rule above (one test per rule, including unquoted
    `yes`/`no`/`on`/`off`, `null` in a tri-state, stored `stale`, `verified` without human, `verified` with a `human_read_on` of `null`, missing quotes,
    a missing dependency id, a dependency cycle, a non-reciprocal conflict, `unspecified` converted to a manifest mode); round-trips; staleness boundary at exactly `max_age_days`.

## Effective commitment (computed, never stored)

A mechanism's **stated** `commitment` is what its own quote says. Its **effective** commitment is what the record can honestly claim once
dependencies and conflicting statements are taken into account. It is computed by the scorer and by display code; it is never written in a record.

**Order of strength**, weakest first: `absent` < `unknown` < `discretionary` < `explicit`.

**Relationships.** `depends_on` is directed (this mechanism is conditional on those). `conflicts_with` is symmetric.

**Rule.** For a mechanism *m*, let *Reach(m)* be the smallest set that contains *m* and is closed under both: if *n* is in the set, every mechanism *n* depends on is in the set; and if *n* is in the set, every mechanism *n* conflicts with is in the set. Then
**effective(*m*) = the weakest stated commitment among all mechanisms in Reach(*m*).**

Consequences (each is tested):
- effective is never stronger than the stated commitment of *m*, of anything *m* depends on (transitively), or of anything in conflict with *m* (transitively);
- mechanisms in conflict with each other share one effective commitment;
- a dependency that is `unknown` makes the dependent `unknown` (it cannot be assessed); a dependency that is `absent` makes it `absent`;
- the result does not depend on the order in which entries or ids are written.

Worked examples (fictional):
1. `hall_of_fame` is `explicit` and `depends_on: [bounty]`; `bounty` is `discretionary`. Effective: both `discretionary`. (The wording "will be given a certificate along with a reward" is explicit, but the reward is not.)
2. Two `bounty` statements, one `explicit` ("will award") and one `discretionary` ("not obliged"), listing each other in `conflicts_with`. Effective: both `discretionary`.
3. `swag` is `explicit` and depends on a `bounty` that is `unknown`. Effective: `unknown`.

Display and explanations show both stated and effective values. A human may disagree with a mapping by editing the record, never by overriding a computed value.

## Relationship to scope manifests

- A manifest may reference `organisation_id` and copy `policy_verified_on`.
- For `bug-bounty-program` and `written-permission` bases, the guard refuses a manifest whose
  `policy_verified_on` is older than the configured maximum age (default 180 days).
- The organisation record, and any score derived from it, never creates or widens a manifest.
- **`unspecified` never becomes a manifest mode.** A manifest's `mode` stays `whitebox | blackbox`, chosen by a human who cites policy wording that
  permits that method. A record whose assets are all `unspecified` can support a reading list, never an authorisation.
