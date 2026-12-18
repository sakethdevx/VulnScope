# Organisation research records

This directory holds **manually researched, human-verified** records of what organisations publicly say and do
about vulnerability disclosure and researcher recognition. It currently contains **no records**.

- Procedure: [docs/organisation-research-protocol.md](../../docs/organisation-research-protocol.md)
- Field definitions: [docs/schemas/organisation.md](../../docs/schemas/organisation.md)
- Fictional filled-in example: [docs/schemas/example.organisation.yaml](../../docs/schemas/example.organisation.yaml)
- Scoring: [docs/recognition-scoring.md](../../docs/recognition-scoring.md)

## Rules

1. One file per organisation: `<id>.yaml`, where `<id>` equals `identity.id`.
2. Every record **starts as `status: draft`**. Only a human who has completed the protocol's review checklist sets `verified`.
   Assistants, scripts and AI tools never set `verified`, `verified_by` or `verified_on`.
3. Public, official sources only. No contact, no testing, no logins. Nothing invented: unknown stays `unknown`.
4. A record is research data, **not authorisation**. It never replaces a scope manifest.
5. Tri-state fields use `true`, `false` or `unknown` (never `yes`/`no`/`null`).

## Pilot workflow (Phase 0)

1. **Choose** 5-10 organisations yourself (suggestion: a mix of open-source projects with `SECURITY.md` and published advisory credits,
   and organisations with public disclosure programmes). Record the list in your pilot notes.
2. **Create** `research/organisations/<id>.yaml` from the template below, `status: draft`.
3. **Research** following the protocol (sections 2-4). Assistants may help find pages; you check every fact.
4. **Self-review** with the protocol checklist (section 6).
5. **Verify** (section 7): you set `status`, `verified_by` and `verified_on` yourself.
6. **Note** pilot observations (time spent, awkward or missing fields, whether the draft rubric profile matches your judgement).
7. **Review together:** the pilot records and notes are reviewed, then the schema and rubric are revised (new versions) before Phase 0 is closed.
   Phase 0 is **not** complete until this review has happened.
8. **Commit** records only after you have reviewed them. They contain public information only; the repository stays private.

## Blank template

Copy everything inside the block into a new `<id>.yaml`. Replace every `FILL` marker; leave things you have not checked as `unknown`.
List sections may hold several entries; delete an entry's block only if you read the policy in full and it truly does not apply
(then use `[]`).

```yaml
identity:
  id: FILL-slug-equals-file-name
  name: FILL
  kind: other                      # open-source-project | company | foundation | government | other
  homepage: FILL-url
  ecosystems: []                   # e.g. [python]

policy_sources:
  - kind: security_policy          # security_policy | security_txt | bounty_program | vdp_platform | advisory_feed | hall_of_fame
    url: FILL-url
    retrieved_on: FILL-YYYY-MM-DD
    content_sha256: null

disclosure_policy:
  policy_url: FILL-url
  coordinated_disclosure: unknown           # true | false | unknown
  disclosure_window_days: unknown           # integer | unknown
  public_disclosure_permitted: unknown      # permitted | forbidden | conditional | unknown
  safe_harbour: unknown                     # explicit | implied | absent | unknown
  safe_harbour_quote: null                  # required if explicit or implied
  requires_nda: unknown                     # true | false | unknown
  requires_account_or_platform: unknown     # true | false | unknown

recognition_mechanisms:
  - type: advisory_credit          # hall_of_fame | advisory_credit | cve_credit | acknowledgements_page | letter_of_recognition | swag | bounty | other
    commitment: unknown            # explicit | discretionary | absent | unknown
    conditions: null
    opt_out_of_credit: unknown     # true | false | unknown
    source_url: FILL-url
    quote: null                    # verbatim; required for explicit / discretionary
    retrieved_on: FILL-YYYY-MM-DD

prior_acknowledgements:
  - kind: advisory_credit
    url: FILL-url
    published_on: FILL-YYYY-MM-DD
    credited_as: "FILL handle exactly as published"
    subject: FILL
    independent: unknown           # true | false | unknown
    observed_on: FILL-YYYY-MM-DD

permitted_assets:
  - asset: FILL
    mode: whitebox                 # whitebox | blackbox
    quote: "FILL verbatim"
    source_url: FILL-url
    notes: null

prohibited_activities:
  - activity: FILL-slug            # e.g. denial-of-service
    quote: "FILL verbatim"
    source_url: FILL-url

reporting:
  channels:
    - kind: other                  # email | form | platform | github-advisory | other
      address_or_url: FILL
      encrypted: unknown           # true | false | unknown
  pgp_fingerprint: null
  expected_content: []
  language: en
  response_targets:
    ack_days: unknown
    triage_days: unknown
    fix_days: unknown

responsiveness_evidence:           # optional: use [] if there is no public evidence
  - url: FILL-url
    metric: FILL                   # e.g. days_from_report_to_fix
    value: "FILL"
    observed_on: FILL-YYYY-MM-DD

blockers: []                       # each: {code, quote, source_url, override: null}

verification:
  status: draft                    # only a human changes this to "verified"
  verified_by: null
  verified_on: null
  max_age_days: 180
  next_review_due: null
  prepared_with_ai: unknown        # true | false | unknown -> set honestly
  notes: null
```
