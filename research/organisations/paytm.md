# Paytm — organisation research draft

- `organisation_id`: `paytm`
- `record_status`: `draft`
- `verified`: `false`
- `verified_by`: `unknown`
- `verified_on`: `unknown`
- `prepared_on`: `2026-12-18`
- `prepared_with_ai`: `true`
- `researcher_review_required`: `true`

## Identity
- Organisation: Paytm
- Official bug bounty policy: https://bugbounty.paytm.com/
- Official Hall of Fame: https://bugbounty.paytm.com/hof/

## Recognition mechanisms
- Explicit commitment: `true`, subject to programme eligibility and discretion.
- Mechanisms: monetary bounty for eligible reports; digital certificates may be issued when a report does not warrant a bounty; Hall of Fame eligibility may follow multiple valid reports.
- Actual recognition evidence: The official Hall of Fame page lists researchers for 2026, 2025, 2024 and earlier years. This is direct evidence of public researcher acknowledgement.
- Policy evidence: “Multiple reports over time can be eligible for Hall of Fame or a digital certificate.” (official policy; excerpt)
- The policy says Hall of Fame acceptance requires multiple valid reports and remains at the team's discretion.

## Authorised opportunity and scope
- The policy describes vulnerability categories and Paytm assets/systems/customers, but the exact in-scope host/app asset list must be captured from the live programme page and any linked scope details before testing.
- Do not infer that all Paytm-owned or Paytm-branded domains, subsidiaries, vendors, APIs, staging systems or infrastructure are in scope.
- Staging, development and QA environments are generally excluded, subject to the narrow server-level issue exception described in the policy.

## Prohibited / restricted activities
- Only target accounts owned by the researcher.
- Do not violate other users' privacy, destroy data or disrupt services.
- Do not use social engineering, spam, DDoS or physical-security attacks.
- If a severe vulnerability permits system access, the policy says not to proceed further.
- Automated scanner-generated reports are excluded.
- Keep communications and vulnerability details confidential.
- The programme has exclusions for low-impact issues, recently disclosed CVEs and other listed categories.

## Reporting procedure
- Use the official bug bounty portal and follow its current submission process.
- Reports must show meaningful security impact on Paytm assets, systems or customers.
- The programme may ask the researcher to participate in testing the effectiveness of remediation.
- Do not share findings with third parties or publicly disclose them without permission.

## Evidence captured
1. Official policy: https://bugbounty.paytm.com/
   - Excerpt: “The minimum reward for eligible bugs is 1000 INR.”
   - Excerpt: “Multiple reports over time can be eligible for Hall of Fame or a digital certificate.”
   - Excerpt: “Automated scanner-generated reports” are excluded.
2. Official Hall of Fame: https://bugbounty.paytm.com/hof/
   - Evidence: Publicly listed researchers for 2026, 2025, 2024 and earlier years.

## Unknowns / human review
- Capture and review the exact current asset scope and any separate programme rules.
- Confirm current bounty categories, reward table and exclusions directly on the programme page.
- Confirm the current report submission route and any account requirements.
- Check whether the Hall of Fame and certificate rules have changed.
- Review confidentiality, remediation verification and artefact-destruction requirements personally.

## Draft assessment
Strong candidate: the programme has an explicit bounty/certificate/Hall of Fame pathway and an official page showing prior acknowledgements. Exact asset scope and current rules must be reviewed before any testing.

## Review status
`draft — not verified — no testing authorised by this record`
