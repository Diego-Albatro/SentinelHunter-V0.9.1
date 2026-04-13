# SentinelHunter Outreach Copy

Use these templates as starting points. Replace placeholders and keep claims specific to authorized testing and available evidence.

## Subject Line Options

- Quick API access-control check?
- BOLA / IDOR testing for your API
- Focused auth testing for user-owned API data
- Can one user access another user's API records?
- Small pilot: API broken access control review

## Short Cold Email

Subject: Quick API access-control check?

Hi `<NAME>`,

I am building SentinelHunter, a focused API testing workflow for BOLA, IDOR, and broken access control.

It compares how the same endpoints respond across separate authorized user accounts, then produces a developer-ready report with affected URLs, response evidence, reproduction steps, and remediation guidance.

If your product has user-owned API resources like profiles, orders, addresses, cards, tickets, or account settings, I can run a small authorized pilot against one scoped API surface.

Would a 20-minute fit call next week be useful?

`<YOUR_NAME>`

## Short LinkedIn Message

Hi `<NAME>` - I am working on SentinelHunter, a focused BOLA / IDOR testing workflow for authenticated APIs. It compares API behavior across separate user accounts and packages the evidence into client-ready reports. If your team has user-owned API resources, would a small pilot scan be worth discussing?

## Warm Intro Message

Hi `<NAME>`,

`<INTRODUCER>` suggested I reach out because your team may be reviewing API security.

SentinelHunter focuses specifically on broken access control, BOLA, and IDOR. The workflow uses two authorized test users to compare API responses and identify cases where one user may access another user's resources.

The pilot is intentionally small: one API host, a few endpoint groups, two safe test accounts, and a report your developers can reproduce.

Would you be open to a short scoping call?

## Follow-Up 1

Hi `<NAME>`,

Quick follow-up on SentinelHunter. The reason I thought it might be relevant is that BOLA / IDOR issues often do not show up in single-user scans. They require checking whether the server enforces object ownership between users.

If helpful, I can send a one-page capability sheet or walk through a sample report.

Would either be useful?

## Follow-Up 2

Hi `<NAME>`,

I will close the loop here. If API access-control testing becomes a priority later, SentinelHunter is designed for a narrow pilot: two test users, one scoped API host, and a client-ready report focused on BOLA / IDOR evidence.

Happy to reconnect when timing is better.

## Pilot Offer Message

Hi `<NAME>`,

For a first pass, I recommend a focused pilot:

- One API host.
- Two authorized test accounts.
- One to three endpoint groups with user-owned resources.
- Non-destructive testing.
- JSON and HTML report delivery.
- Optional retest after fixes.

The goal is to answer one concrete question: can one authenticated user access data that should belong to another user?

If that scope fits, I can send the scan scope template.

## Bug Bounty / Security Team Message

Hi `<NAME>`,

I am reaching out about SentinelHunter, a focused workflow for API BOLA / IDOR testing. It is designed for authorized multi-user testing and produces structured evidence rather than broad scanner noise.

If your program allows coordinated testing with provided accounts or safe test tenants, I would be interested in running a scoped pilot and sharing the resulting report format.

I will not test outside written authorization or use real customer data.

Would you be the right person to discuss a safe scope?

## Founder / Operator DM

Quick idea: if your API has user-owned records, I can run a small BOLA / IDOR pilot with two safe test users and give you a reproducible report showing whether object ownership checks hold up. No dashboard, no big pentest package - just focused broken-access-control evidence.

## Concise Service Summary Block

SentinelHunter is focused API broken-access-control testing. It compares authenticated responses across separate user contexts to identify likely BOLA / IDOR issues, then delivers HTML and JSON reports with evidence, reproduction steps, impact, and remediation guidance.

## CTA Variants

- Want me to send the one-page capability sheet?
- Should I send the scan scope template?
- Open to a 20-minute fit call?
- Want to see a sample report walkthrough?
- Would a small pilot against one API host make sense?
