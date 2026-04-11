# Report Cover Note

## Engagement

- Client: `[Client Name]`
- Target: `[Target URL or API host]`
- Scan date: `[YYYY-MM-DD]`
- Operator: `[Operator Name]`
- Environment: `[Production / Staging / Demo]`

## Scope summary

SentinelHunter reviewed the approved API scope for broken access-control behavior, with emphasis on BOLA and IDOR. Testing used authorized test accounts and compared responses across multiple user contexts.

## Auth contexts

- User A: `[Role or test account label]`
- User B: `[Role or test account label]`
- Additional contexts: `[Optional]`

No real bearer tokens or cookies are included in this report. Reproduction steps use placeholders such as `<USER_A_TOKEN>` and `<USER_B_TOKEN>`.

## Deliverables

- HTML report.
- JSON report.
- Findings summary.
- Retest instructions.

## Limitations

- Testing was limited to approved endpoints and agreed rate limits.
- Results reflect the application state during the scan window.
- Retest is required to confirm remediation.
- This report is not a full source code audit or compliance certification.

## Recommended review order

1. Critical findings.
2. High findings.
3. Findings with direct object references.
4. Endpoints containing user-owned records.
5. Retest planning.

