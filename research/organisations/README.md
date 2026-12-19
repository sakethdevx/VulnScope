# Organisation research records

This directory holds **manually researched, human-verified** records of what organisations publicly say and do
about vulnerability disclosure and researcher recognition. Schema: **v0.2**.

**Current state.** It contains five **draft** pilot records (`<id>.yaml`). None is verified, and none authorises testing. They were first written
to schema v0.1 and have been migrated to v0.2 (see [the pilot findings](../../docs/phase0-pilot-findings.md)). The `<id>.md` files beside them are
the original prose research notes: **they are not records**, they are kept unchanged as an audit trail, and nothing reads them.

- Procedure: [docs/organisation-research-protocol.md](../../docs/organisation-research-protocol.md)
- Field definitions: [docs/schemas/organisation.md](../../docs/schemas/organisation.md)
- Fictional filled-in example: [docs/schemas/example.organisation.yaml](../../docs/schemas/example.organisation.yaml)
- Scoring: [docs/recognition-scoring.md](../../docs/recognition-scoring.md)

## Rules

1. One file per organisation: `<id>.yaml`, where `<id>` equals `identity.id`. Prose notes are not records.
2. Every record **starts as `status: draft`**. Only a human who has completed the protocol's review checklist sets `verified`.
   Assistants, scripts and AI tools never set `verified`, `verified_by`, `verified_on` or `human_read_on`.
3. Public, official sources only. No contact, no testing, no logins. Nothing invented: unknown stays `unknown`.
4. A record is research data, **not authorisation**. It never replaces a scope manifest, and `unspecified` assets grant no permission.
5. Tri-state fields use `true`, `false` or `unknown` (never `yes`/`no`/`null`).
6. `human_read_on` is set only after a **human has read the source's content**. An AI report or AI quote-checking never qualifies.
7. Corrections are logged in `correction_log` (append-only), separating reader errors from real policy changes.

## Pilot workflow (Phase 0)

1. **Choose** 5-10 organisations yourself (suggestion: a mix of open-source projects with `SECURITY.md` and published advisory credits,
   and organisations with public disclosure programmes). Record the list in your pilot notes.
2. **Create** `research/organisations/<id>.yaml` from the template below, `status: draft`.
3. **Research** following the protocol (sections 2-4). Assistants may help find, read and draft under protocol section 1a; you check every fact.
4. **Self-review** with the protocol checklist (section 6).
5. **Verify** (section 7): you read each source, set `human_read_on`, and set `status`, `verified_by` and `verified_on` yourself.
6. **Note** pilot observations (time spent, awkward or missing fields, whether the draft rubric profile matches your judgement).
7. **Review together:** the pilot records and notes are reviewed, then the schema and rubric are revised (new versions) before Phase 0 is closed.
   Phase 0 is **not** complete until this review has happened.
8. **Commit** records only after you have reviewed them. They contain public information only.

## Blank template

Copy everything inside the block into a new `<id>.yaml`. Replace every `FILL` marker; leave things you have not checked as `unknown`.
List sections may hold several entries; use `[]` only where the matching status field or protocol rule allows it, never as a way to say "not checked".

```yaml
schema_version: "0.2"

identity:
  id: FILL-slug-equals-file-name
  name: FILL
  kind: other                      # open-source-project | company | foundation | government | other
  homepage: FILL-url
  ecosystems: []                   # e.g. [python]

policy_sources:                    # every official page that matters, with how it was obtained
  - kind: security_policy          # security_policy | security_txt | bounty_program | vdp_platform | advisory_feed | hall_of_fame | terms_document | pgp_key | other
    url: FILL-url
    retrieval_status: not_attempted  # read_complete | read_partial | unreadable | not_attempted
    attempted_on: null             # date of the last attempt; null only for not_attempted
    retrieved_on: null             # date text was obtained; null for unreadable / not_attempted
    retrieval_note: null           # required for read_partial / unreadable
    content_sha256: null
    human_read_on: null            # a human sets this after reading the content; never an assistant

disclosure_policy:
  policy_url: FILL-url
  coordinated_disclosure: unknown           # true | false | unknown
  disclosure_window_days: unknown           # integer | unknown (a minimum confidentiality period is not a window)
  public_disclosure_permitted: unknown      # permitted | conditional | restricted | forbidden | unknown
  safe_harbour: unknown                     # explicit | implied | absent | unknown
  safe_harbour_quote: null                  # required if explicit or implied
  requires_nda: unknown                     # true | false | unknown
  requires_account_or_platform: unknown     # true | false | unknown

recognition_mechanisms:
  - id: FILL-slug-unique-in-record
    type: advisory_credit          # hall_of_fame | advisory_credit | cve_credit | acknowledgements_page | letter_of_recognition | swag | bounty | other
    commitment: unknown            # explicit | discretionary | absent | unknown (what the quote says)
    conditions: null
    depends_on: []                 # ids of mechanisms this one is conditional on
    conflicts_with: []             # ids of same-type mechanisms whose statements disagree (declare on both sides)
    tiers: []                      # levels exactly as printed
    opt_out_of_credit: unknown     # true | false | unknown
    source_url: FILL-url
    quote: null                    # verbatim; required for explicit / discretionary
    retrieved_on: null             # required unless commitment is unknown

prior_acknowledgements:
  - kind: advisory_credit
    url: FILL-url
    published_on: FILL-YYYY-MM-DD  # an exact day shown on the page; then published_period is null
    published_period: null
    credited_as: "FILL handle exactly as published, or unknown"
    subject: null                  # advisory id or category as displayed; null if none shown
    independent: unknown           # true | false | unknown
    observed_on: FILL-YYYY-MM-DD
  - kind: hall_of_fame             # use this form only when the page shows just a period (a year, a quarter)
    url: FILL-url
    published_on: null
    published_period:              # exactly one of published_on / published_period is set
      as_printed: "FILL period exactly as shown"
      starts_on: FILL-YYYY-MM-DD
      ends_on: FILL-YYYY-MM-DD
    credited_as: unknown
    subject: null
    independent: unknown
    observed_on: FILL-YYYY-MM-DD

permitted_assets:
  - asset: FILL
    mode: unspecified              # whitebox | blackbox | unspecified (listed, no testing method stated; grants no permission)
    quote: "FILL verbatim"
    source_url: FILL-url
    notes: null

exclusions:
  - kind: asset                    # asset | environment | report_type | vulnerability_class
    item: FILL
    quote: "FILL verbatim"
    source_url: FILL-url
    notes: null

prohibited_activities:
  - activity: FILL-slug            # e.g. denial-of-service
    quote: "FILL verbatim"
    source_url: FILL-url

eligibility_conditions:
  - kind: other                    # age | employment | individual_only | first_reporter | declaration | prior_conduct | payment_method | other
    quote: "FILL verbatim"
    source_url: FILL-url
    notes: null

reporting:
  channels_status: listed          # listed | none_published | unassessed (the last two require channels: [])
  channels:
    - kind: other                  # email | form | platform | github-advisory | other
      address_or_url: FILL         # unknown if the channel exists but the address cannot be read
      encrypted: unknown           # true | false | unknown
  pgp_fingerprint: null
  pgp_key_url: null
  expected_content: []
  language: en
  response_targets:                # plain days only; anything else goes in response_statements
    ack_days: unknown
    triage_days: unknown
    fix_days: unknown
  response_statements:
    - stage: unspecified           # acknowledgement | triage | first_response | fix | unspecified
      days: unknown
      day_type: unspecified        # calendar | working | unspecified
      strength: advice             # commitment | best_effort | advice
      quote: "FILL verbatim"
      source_url: FILL-url

responsiveness_evidence:           # optional: use [] if there is no public evidence
  - url: FILL-url
    metric: FILL                   # e.g. days_from_report_to_fix
    value: "FILL"
    observed_on: FILL-YYYY-MM-DD

blockers: []                       # each: {code, quote, source_url, override: null}

correction_log:                    # append-only; never edit or delete an entry
  - logged_on: FILL-YYYY-MM-DD
    found_on: null                 # only if documented; never guessed
    kind: undetermined             # reader_error | policy_change | undetermined
    field: FILL.dotted.path
    was: "FILL"
    now: "FILL"
    found_by: human_review         # ai_assisted_reconciliation | human_review (never claim human_review unless a human did it)
    source_url: null
    evidence: null                 # required for reader_error and policy_change

verification:
  status: draft                    # only a human changes this to "verified"
  verified_by: null
  verified_on: null
  max_age_days: 180
  next_review_due: null
  prepared_with_ai: unknown        # true | false | unknown -> set honestly
  notes: null
```
