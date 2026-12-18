# Zepto — organisation research draft

- `organisation_id`: `zepto`
- `record_status`: `draft`
- `verified`: `false`
- `verified_by`: `unknown`
- `verified_on`: `unknown`
- `prepared_on`: `2026-12-18`
- `prepared_with_ai`: `true`
- `researcher_review_required`: `true`

## Identity
- Organisation: Zepto
- Official policy: https://www.zepto.com/s/responsible-disclosure-policy

## Recognition mechanisms
- Explicit commitment: `true`, but discretionary.
- Mechanism: Hall of Fame.
- Actual recognition evidence: The policy page describes the Hall of Fame, but this research pass did not independently verify a current list of past researcher entries. Treat historical acknowledgement evidence as `unknown` until the official list is confirmed.
- Policy evidence: “Types of Recognition — Hall of Fame” (official policy; excerpt).
- The company determines eligibility and recognition based on risk, impact, ease of exploitation and report quality. Low-risk issues may not qualify.

## Authorised opportunity and scope
The policy lists:
- Zepto Android app
- Zepto iOS app
- Zepto Delivery Partner app
- Zepto Cafe app
- `zeptonow.com`
- `zepto.co.in`
- `zepto.com`

This list must be checked against the current policy at the time of any proposed research. It does not authorise third-party applications, suppliers, acquired-company systems or other assets not listed.

## Prohibited / restricted activities
- Automated testing and scanner-generated reports are excluded.
- Do not access sensitive information; use a test account/system.
- Do not perform denial-of-service or other disruptive actions.
- Do not exploit a discovered vulnerability or probe further to demonstrate additional risk.
- Do not publicly disclose details without Zepto's permission.
- First responsible reporter requirement applies.
- Recognition is discretionary; not every valid bug qualifies for Hall of Fame.

## Reporting procedure
- The policy describes a vulnerability report form and provides `security@zepto.com`.
- Provide enough detail to recreate the scenario.
- If a vulnerability could expose customer/system information or impair normal operation, stop short of exploitation and report the issue.
- Policy says all valid reports are investigated and responded to, but does not promise a fixed response time.

## Evidence captured
1. Official policy: https://www.zepto.com/s/responsible-disclosure-policy
   - Excerpt: “Recognition for such reports are entirely at Zepto’s discretion”
   - Excerpt: “Vulnerabilities found through automated testing” are excluded.
   - Excerpt: “You do not exploit a security vulnerability that you discover”
   - Scope list is explicitly provided on the policy page.

## Unknowns / human review
- Confirm whether Zepto has a separate current Hall of Fame page and capture actual published entries if available.
- Confirm the exact current scope and reporting form before any research.
- Clarify whether any rate limits, test-account requirements or additional platform terms apply.
- Review the current exclusions and terms personally.

## Draft assessment
Good recognition-first candidate because it explicitly operates a Hall of Fame and publishes an asset list. However, the no-automation and no-exploitation rules mean VulnScope's automated discovery workflow must not be used against these assets under this policy.

## Review status
`draft — not verified — no testing authorised by this record`
