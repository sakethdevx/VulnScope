# World Health Organization (WHO) — organisation research draft

- `organisation_id`: `who`
- `record_status`: `draft`
- `verified`: `false`
- `verified_by`: `unknown`
- `verified_on`: `unknown`
- `prepared_on`: `2026-12-18`
- `prepared_with_ai`: `true`
- `researcher_review_required`: `true`

## Identity
- Organisation: World Health Organization (WHO)
- Official policy: https://www.who.int/about/cybersecurity/vulnerability-hall-of-fame
- Recognition page: https://www.who.int/about/cybersecurity/vulnerability-hall-of-fame/ethical-hacker-list

## Recognition mechanisms
- Explicit commitment: `true`
- Mechanism: Public acknowledgement after remediation; listing on the ethical hacker list is at WHO's discretion.
- Financial reward: None. The policy says reports are pro bono and without expectation of financial or other compensation.
- Policy evidence: “Once the vulnerability has been remediated, the reporter will be acknowledged” (official policy; excerpt).
- Actual recognition evidence: The official list contains named researchers and vulnerability descriptions, including entries dated 2026-10-23 and 2026-10-03 (as displayed when researched).
- Recognition certainty: Acknowledgement is described as conditional on the policy and remediation; public listing is discretionary.

## Authorised opportunity and scope
- Policy describes disclosures concerning WHO publicly accessible information systems.
- This wording is not a substitute for an asset-specific scope decision. Do not infer that every WHO subdomain, partner system, vendor system or third-party service is authorised.
- Before any testing, the researcher must identify the exact asset and confirm it is owned/operated by WHO and covered by the current policy. If ownership or scope is unclear, do not test.

## Prohibited / restricted activities
- No denial-of-service or disruptive activity.
- Do not attempt to access private data or user accounts.
- Findings must remain confidential for at least 90 days after reporting or until WHO publishes the disclosure on its site.
- The reporter must be the first reporter.
- WHO reserves the right to accept or reject reports.
- The policy includes additional eligibility declarations concerning human-rights abuses, forced/child labour and anti-personnel mines; researcher must read and assess these personally.

## Reporting procedure
- Policy instructs reporters to email vulnerability@who.int.
- PGP encryption is required by the policy; the policy publishes a PGP fingerprint.
- Provide sufficient technical information for reproduction and verification.
- Do not submit until the researcher has read the complete current policy and confirmed the asset is in scope.

## Evidence captured
1. Official policy: https://www.who.int/about/cybersecurity/vulnerability-hall-of-fame
   - Excerpt: “provided pro bono without expectation of financial or other compensation.”
   - Excerpt: “must remain confidential for at least 90 days”
2. Official researcher list: https://www.who.int/about/cybersecurity/vulnerability-hall-of-fame/ethical-hacker-list
   - Evidence: public list of named researchers, vulnerability categories and dates, including 2026 entries.

## Unknowns / human review
- Exact assets currently included under “WHO publicly accessible information systems”.
- Whether any asset has a separate owner or third-party operator.
- Current PGP key validity and fingerprint; verify directly before use.
- Whether the current policy has changed since this research snapshot.
- Researcher eligibility declarations require personal review.

## Draft assessment
Strong documented recognition history and an explicit post-remediation acknowledgement commitment. No financial reward. Keep as a high-priority research candidate, not an automatically authorised target.

## Review status
`draft — not verified — no testing authorised by this record`
