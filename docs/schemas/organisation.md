# Organisation record schema (v0, preliminary)

Status: **Phase 0 draft.** Used for *manual* research now; becomes validated Pydantic models in
Phase 1b and database tables in Phase 2. Expect revisions after the pilot (see PROJECT_PLAN.md).

An organisation record describes **what an organisation publicly says and does** about
vulnerability reports and researcher recognition. It is research data, **not an authorisation**.
Only a human-created scope manifest (see `scopes/example.scope.yaml`) authorises testing.

## Principles

1. **Public, official sources only.** Security policies, `SECURITY.md`, `security.txt`, programme pages,
   published advisories. No private emails, leaked documents, or authenticated areas.
2. **Every claim carries its source.** Each non-trivial field has `source_url`, `retrieved_on` and,
   for commitments, a short verbatim `quote`. A field with no source is `unknown`, never guessed.
3. **Unknown is not zero.** Missing information is recorded as `unknown` and displayed as such.
4. **Human verification.** Records start as `draft`. Only a human who has read the policy sets
   `verification.status: verified`. Records go `stale` automatically after `max_age_days` (default 180).
5. **Minimal personal data.** Prior-acknowledgement entries record only what the organisation publicly
   published (handle as published, URL, date). No profiling of individuals.
6. **No contact.** Researching a record never involves contacting the organisation or touching its systems.
   Reading a public policy page in a browser is the extent of it.

## Fields

### `identity`
| Field | Type | Notes |
|---|---|---|
| `id` | slug | Stable, e.g. `example-org` |
| `name` | string | |
| `kind` | enum | `open-source-project`, `company`, `foundation`, `government`, `other` |
| `homepage` | url | |
| `ecosystems` | list | Languages/ecosystems relevant to us (e.g. `python`, `javascript`) |

### `policy_sources`  *(list)*
Where each policy was read. Basis for verification and change detection.
`kind` (`security_policy`, `security_txt`, `bounty_program`, `vdp_platform`, `advisory_feed`, `hall_of_fame`),
`url`, `retrieved_on`, `content_sha256` (optional, to detect later changes).

### `disclosure_policy`
`policy_url`, `coordinated_disclosure: yes|no|unknown`, `disclosure_window_days`, `public_disclosure_permitted: yes|no|conditional|unknown`,
`safe_harbour: explicit|implied|none|unknown` (+ `quote`), `requires_nda: yes|no|unknown`, `requires_account_or_platform`.

### `recognition_mechanisms`  *(list)*
What the organisation **commits** to. One entry per mechanism.
| Field | Notes |
|---|---|
| `type` | `hall_of_fame`, `advisory_credit`, `cve_credit`, `acknowledgements_page`, `letter_of_recognition`, `swag`, `bounty`, `other` |
| `commitment` | `explicit` (written, unconditional or clearly conditional), `discretionary` ("may", "at our discretion"), `none`, `unknown` |
| `conditions` | e.g. "first reporter only", "valid and in-scope" |
| `opt_out_of_credit` | `yes|no|unknown` (can the reporter choose anonymity) |
| `source_url`, `quote`, `retrieved_on` | required for anything other than `none`/`unknown` |

### `prior_acknowledgements`  *(list)*
**Evidence that recognition actually happened**, kept separate from commitments.
`kind` (same vocabulary as mechanisms), `url` (the public page), `published_on`, `credited_as` (handle as published),
`subject` (e.g. advisory id), `independent: true|false` (true when corroborated outside the organisation's own page,
e.g. GHSA/NVD credits), `observed_on`.

### `permitted_assets`  *(list)*
What the policy lets researchers test. `asset` (repo URL, host pattern, product), `mode` (`whitebox`, `blackbox`),
`quote`, `source_url`, `notes`. Open-source repositories with a public security policy are listed here too.

### `prohibited_activities`  *(list)*
`activity` (e.g. `denial-of-service`, `social-engineering`, `testing-production-data`, `public-disclosure-before-fix`),
`quote`, `source_url`. Feeds the manifest's `forbidden_actions`.

### `reporting`
`channels` (list of `{kind: email|form|platform|github-advisory|other, address_or_url, encrypted: bool}`),
`pgp_fingerprint` (optional), `expected_content` (required report fields), `language`, `response_targets`
(`{ack_days, triage_days, fix_days}` as published, else `unknown`).

### `responsiveness_evidence`  *(list, optional)*
Public, objective evidence of how reports are handled: platform statistics pages, advisory timelines
(`reported_on` -> `fixed_on`). `url`, `metric`, `value`, `observed_on`.

### `blockers`  *(list)*
Facts that should keep the organisation off a shortlist until a human decides otherwise (policy forbids source
analysis, NDA required before testing, independent researchers excluded, no assets we can lawfully test, ...).
`code`, `quote`, `source_url`, `override: {by, on, reason}` (optional, human only).

### `verification`
| Field | Notes |
|---|---|
| `status` | `draft` -> `verified` -> `stale` (computed) |
| `verified_by` | human researcher identifier (never an automated actor) |
| `verified_on` | date the human last read the *current* policy end to end |
| `max_age_days` | default 180 |
| `next_review_due` | derived |
| `notes` | what was checked, caveats |

### `score_snapshot` *(derived, never hand-edited)*
Output of the recognition scoring rubric (see `docs/recognition-scoring.md`): rubric version, four sub-scores,
per-criterion contributions, blockers, computed date. Stored only so results are reproducible and explainable.

## Relationship to scope manifests

- A manifest may reference `organisation_id` and copy `policy_verified_on`.
- For `bug-bounty-program` and `written-permission` bases, the guard refuses a manifest whose
  `policy_verified_on` is older than the configured maximum age (default 180 days).
- The organisation record, and any score derived from it, never creates or widens a manifest.

See `docs/schemas/example.organisation.yaml` for a filled-in placeholder.
