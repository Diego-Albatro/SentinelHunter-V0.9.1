# SentinelHunter Outreach Message Templates

Replace bracketed placeholders before sending. Keep messages short and specific.

## Concise service summary block

SentinelHunter is a focused API broken-access-control testing service for BOLA and IDOR issues. It compares multiple authorized user contexts against the same API endpoints to find cases where one user may access another user's records. Deliverables include a client-ready JSON/HTML report, reproduction steps, response comparison evidence, and remediation guidance.

## Short cold outreach

Subject: Quick API access-control check for [Company]

Hi [Name],

I run SentinelHunter, a focused API security testing service for BOLA and IDOR issues.

The test compares two authorized user accounts against the same API endpoints to identify broken object-level authorization, such as one user accessing another user's records.

If [Company] has authenticated APIs with profiles, orders, addresses, tickets, cards, or similar user-owned data, I can run a small scoped review and deliver a concise report with reproduction steps and remediation guidance.

Would a 15 minute call next week be useful?

## Warm intro message

Hi [Name],

[Mutual contact] suggested I reach out.

I am offering a focused SentinelHunter review for API broken access control, especially BOLA and IDOR. It is designed for teams that want a practical check using two test user accounts rather than a broad generic scan.

The output is a short client-ready report with affected endpoints, request examples, User A vs User B response comparison, business impact, and remediation steps.

Would you be open to a small pilot scope?

## Follow-up message

Hi [Name],

Following up on the API access-control review idea.

The smallest useful scope is one API host, two authorized test users, and a shortlist of high-value endpoints such as users, orders, addresses, basket, cards, tickets, or profile data.

If helpful, I can send a one-page scope template so your team can decide quickly whether this is worth testing.

Would you like me to send that?

## Bug-bounty or pilot outreach

Hi [Name],

I am looking for one or two pilot clients for SentinelHunter, a BOLA/IDOR focused API testing service.

The pilot is intentionally narrow:

- authorized testing only
- two test users supplied by you
- API endpoints that contain user-owned records
- report with reproduction steps and response evidence
- no destructive testing

If the test finds nothing meaningful, you still receive the report and access-control notes. If it finds a valid issue, you get a fix-ready finding with evidence.

Would you consider a small pilot?

## Call booking CTA options

Use one:

- Would a 15 minute scoping call next week work?
- Should I send the scan scope template?
- Who is the best person to ask about API authorization testing?
- If this is not timely, should I check back next month?

