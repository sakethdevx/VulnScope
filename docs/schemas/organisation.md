# Organisation record schema (v0.1, preliminary)

Status: **Phase 0 draft.** Used for *manual* research now (see
[the research protocol](../organisation-research-protocol.md)); becomes validated Pydantic models in
Phase 1b and database tables in Phase 2. Expect revisions after the pilot (see PROJECT_PLAN.md).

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
   `absent` / `false` means *the whole policy was read and the thing is not there*. Record `absent`/`false` only
   after a complete read.
4. **Human verification.** Records start as `draft`. Only a human who has read the policy sets
   `verification.status: verified`. Verified records go `stale` automatically after `max_age_days` (default 180).
5. **Minimal personal data.** Prior-acknowledgement entries record only what the organisation publicly
   published (handle as published, URL, date). No profiling of individuals.
6. **No contact.** Researching a record never involves contacting the organisation or touching its systems.
   Reading a public policy page in a browser is the extent of it.

## Value conventions

These make records unambiguous for humans and mechanically checkable in Phase 1b.

| Kind | Allowed values | Notes |
|---|---|---|
| **Tri-state** | `true`, `false`, `unknown` | Lowercase, unquoted for the booleans. `unknown` is a plain string. **Never write `yes`, `no`, `on`, `off`, `y` or `n`**: YAML 1.1 parsers (including PyYAML) silently turn them into booleans, which is how this convention came about. Never `null`. |
| **Closed enum** | Listed per field, lowercase | No free-form values. Unlisted values are rejected. Enums never use `no`/`none`/`null` as a value. |
| **Number-or-unknown** | integer, or `unknown` | e.g. `disclosure_window_days`, response targets. |
| **Date** | ISO `YYYY-MM-DD` (unquoted) | `retrieved_on` is the day the page was read. |
| **Nullable text** | string or `null` | `null` means *not applicable / not yet set*. Allowed only where a field says **nullable**. |
| **Quote** | verbatim string, 1-2 sentences | Copied exactly; ellipses `[...]` for omissions. Short quotes only. |

## Fields

Every field below must appear in a complete record. Tables list the name, type, whether the field is
required (**req**) and notes. `[]` marks a list of items.

### `identity`
| Field | Type | Req | Notes |
|---|---|---|---|
| `id` | slug | yes | Stable, lowercase, e.g. `example-org`; equals the file name |
| `name` | string | yes | |
| `kind` | enum | yes | `open-source-project`, `company`, `foundation`, `government`, `other` |
| `homepage` | url | yes | |
| `ecosystems` | list of strings | yes | Languages/ecosystems relevant to us (e.g. `python`); may be empty |

### `policy_sources` `[]`
Where each policy was read. Basis for verification and change detection.
| Field | Type | Req | Notes |
|---|---|---|---|
| `kind` | enum | yes | `security_policy`, `security_txt`, `bounty_program`, `vdp_platform`, `advisory_feed`, `hall_of_fame` |
| `url` | url | yes | Prefer a stable/permanent link (e.g. commit-pinned GitHub URL) |
| `retrieved_on` | date | yes | |
| `content_sha256` | string | nullable | Hash of the saved text you read, to detect later changes; optional |

### `disclosure_policy`
| Field | Type | Req | Notes |
|---|---|---|---|
| `policy_url` | url | yes | |
| `coordinated_disclosure` | tri-state | yes | |
| `disclosure_window_days` | number-or-unknown | yes | |
| `public_disclosure_permitted` | enum | yes | `permitted`, `forbidden`, `conditional`, `unknown` |
| `safe_harbour` | enum | yes | `explicit`, `implied`, `absent`, `unknown` |
| `safe_harbour_quote` | quote | nullable | Required when `safe_harbour` is `explicit` or `implied` |
| `requires_nda` | tri-state | yes | |
| `requires_account_or_platform` | tri-state | yes | Must you register on a platform to report? |

### `recognition_mechanisms` `[]`
What the organisation **commits** to. One entry per mechanism.
| Field | Type | Req | Notes |
|---|---|---|---|
| `type` | enum | yes | `hall_of_fame`, `advisory_credit`, `cve_credit`, `acknowledgements_page`, `letter_of_recognition`, `swag`, `bounty`, `other` |
| `commitment` | enum | yes | `explicit` (written; unconditional or clearly conditional), `discretionary` ("may", "at our discretion"), `absent` (policy read in full; not offered), `unknown` |
| `conditions` | text | nullable | e.g. "first reporter only", "valid and in-scope" |
| `opt_out_of_credit` | tri-state | yes | Can the reporter choose anonymity? |
| `source_url` | url | yes | Required for every commitment value except `unknown` |
| `quote` | quote | nullable | Required for `explicit` and `discretionary`; `null` for `absent`/`unknown` |
| `retrieved_on` | date | yes | |

### `prior_acknowledgements` `[]`
**Evidence that recognition actually happened**, kept separate from commitments.
| Field | Type | Req | Notes |
|---|---|---|---|
| `kind` | enum | yes | Same vocabulary as `recognition_mechanisms.type` |
| `url` | url | yes | The public page |
| `published_on` | date | yes | |
| `credited_as` | string | yes | Handle exactly as published; no profiling |
| `subject` | string | yes | e.g. advisory id |
| `independent` | tri-state | yes | `true` when corroborated outside the organisation's own page (e.g. GHSA/NVD credits) |
| `observed_on` | date | yes | When you saw it |

### `permitted_assets` `[]`
What the policy lets researchers test. Open-source repositories with a public security policy are listed here too.
| Field | Type | Req | Notes |
|---|---|---|---|
| `asset` | string | yes | Repo URL, host pattern or product |
| `mode` | enum | yes | `whitebox`, `blackbox` |
| `quote` | quote | yes | |
| `source_url` | url | yes | |
| `notes` | text | nullable | |

### `prohibited_activities` `[]`
Feeds the manifest's `forbidden_actions`.
| Field | Type | Req | Notes |
|---|---|---|---|
| `activity` | slug | yes | e.g. `denial-of-service`, `social-engineering`, `testing-production-data`, `public-disclosure-before-fix` |
| `quote` | quote | yes | |
| `source_url` | url | yes | |

### `reporting`
| Field | Type | Req | Notes |
|---|---|---|---|
| `channels` | list | yes | Items below; at least one unless none is published (then use `[]` and add a blocker) |
| `kind` | enum | yes | *(channel)* `email`, `form`, `platform`, `github-advisory`, `other` |
| `address_or_url` | string | yes | *(channel)* |
| `encrypted` | tri-state | yes | *(channel)* Private/encrypted transport (PGP, private advisory, platform) |
| `pgp_fingerprint` | string | nullable | |
| `expected_content` | list of strings | yes | Required report fields as published; may be empty |
| `language` | string | yes | e.g. `en` |
| `response_targets` | mapping | yes | Items below |
| `ack_days` | number-or-unknown | yes | *(response target)* Published acknowledgement target |
| `triage_days` | number-or-unknown | yes | *(response target)* |
| `fix_days` | number-or-unknown | yes | *(response target)* |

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
policy contradicts itself on scope, ...). Usually empty. *(Item fields are exempt from the example-consistency
test because a sample blocker would make the example organisation misleading.)*
| Field | Type | Req | Notes |
|---|---|---|---|
| `code` | slug | yes | |
| `quote` | quote | yes | |
| `source_url` | url | yes | |
| `override` | mapping or null | nullable | `{by, on, reason}`; **human only** |

### `verification`
| Field | Type | Req | Notes |
|---|---|---|---|
| `status` | enum | yes | Stored: `draft` or `verified`. `stale` is **computed**, never stored |
| `verified_by` | string | nullable | Human researcher identifier. `null` while `draft`. Never an automated actor |
| `verified_on` | date | nullable | Day the human last read the *current* policy end to end. `null` while `draft` |
| `max_age_days` | integer | yes | Default `180` |
| `next_review_due` | date | nullable | Derived (`verified_on + max_age_days`); informational |
| `prepared_with_ai` | tri-state | yes | Was an AI assistant used to gather or draft any content? If `true`, every quote must have been re-checked against the live page by the human |
| `notes` | text | nullable | What was checked, caveats, conflicts found |

### `score_snapshot` *(derived, never hand-edited, absent from hand-written records)*
Output of the recognition scoring rubric ([recognition-scoring.md](../recognition-scoring.md)): rubric version,
per-dimension raw points, assessed maximum and coverage, per-criterion contributions, blockers, computed date.
Stored only so results are reproducible and explainable. *(Exempt from the example-consistency test.)*

## Phase 1b validation requirements

Phase 1b implements these as Pydantic models plus a loader. Each rule needs a unit test (listed below).

1. **Closed models.** Unknown keys are rejected (`extra="forbid"`) so typos fail loudly.
2. **Tri-state type.** Accept exactly `True`, `False`, or the string `"unknown"` (strict; no coercion). Reject `null`,
   `"yes"`, `"no"`, `"true"`, `"false"`, `0`, `1`.
3. **Loader defends against YAML 1.1 aliasing.** PyYAML turns unquoted `yes/no/on/off/y/n` into booleans. The loader
   uses a `SafeLoader` subclass whose boolean resolver recognises **only** lowercase `true` and `false`; `yes`, `on`,
   etc. then arrive as strings and are rejected with the message "use true, false or unknown". (Alternative if a
   YAML 1.2 parser is chosen: the same strictness must be tested.)
4. **Enums are closed and lowercase.** Reject unlisted values, including `none`, `no`, `null`.
5. **Dates** parse as `date` (not datetime, not free strings). `retrieved_on`/`observed_on`/`verified_on` may not be in the future.
6. **Cross-field rules.**
   - `commitment` of `explicit` or `discretionary` requires `quote`, `source_url`, `retrieved_on`.
   - `safe_harbour` of `explicit` or `implied` requires `safe_harbour_quote`.
   - `status: verified` requires non-null `verified_by` and `verified_on`, at least one `policy_sources` entry, and every claim
     carrying `source_url` + `retrieved_on`.
   - `status: draft` forbids relying on the record in scoring (the scorer treats it as zero and flags it).
   - `verified_by` must not match an automated-actor marker (e.g. `ai`, `bot`, `system`, `claude`).
   - Stored `status` of `stale` is rejected; staleness is computed from `verified_on` + `max_age_days`.
   - `ecosystems`, `id` format; `id` equals the file name.
7. **Required tests:** accepts the fictional example; rejects each rule above (one test per rule, including unquoted
   `yes`/`no`/`on`/`off`, `null` in a tri-state, stored `stale`, `verified` without human, missing quotes);
   round-trips; staleness boundary at exactly `max_age_days`.

## Relationship to scope manifests

- A manifest may reference `organisation_id` and copy `policy_verified_on`.
- For `bug-bounty-program` and `written-permission` bases, the guard refuses a manifest whose
  `policy_verified_on` is older than the configured maximum age (default 180 days).
- The organisation record, and any score derived from it, never creates or widens a manifest.
