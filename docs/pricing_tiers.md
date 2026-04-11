# SentinelHunter Starter Pricing Tiers

These tiers are pragmatic starter packages for an early service business. They are not market claims and should be adjusted based on client risk, scope, urgency, and operator availability.

## Tier 1: API Access-Control Quick Check

Best for:

- Small SaaS teams.
- One API host.
- A narrow set of user-owned endpoints.
- Early validation before a bigger review.

Scope assumptions:

- 1 API host or application base URL.
- Up to 10 priority endpoints.
- 2 test user accounts.
- No destructive testing.
- Standard business-hours scan window.

Includes:

- Scope confirmation.
- Multi-context authenticated scan.
- Review of auth-diff, BOLA, and IDOR findings.
- JSON and HTML report.
- Short findings summary.
- One written clarification round.

Retest policy:

- One lightweight retest of up to 3 fixed findings within 14 days.

Turnaround:

- Usually 2 to 3 business days after access is validated.

Exclusions:

- Source review.
- Full manual penetration test.
- Complex role matrix testing.
- Continuous monitoring.

Operator notes:

- Keep this tier tightly scoped.
- Use it as the fastest paid pilot.
- Do not accept vague "test everything" scope under this tier.

## Tier 2: BOLA/IDOR Focused API Review

Best for:

- Teams with multiple user-owned resource types.
- Products with accounts, orders, addresses, cards, support tickets, baskets, or profiles.
- Clients who need a more complete access-control review.

Scope assumptions:

- 1 to 2 API hosts.
- Up to 25 priority endpoints.
- 2 to 3 auth contexts.
- Normal user-to-user access boundaries.
- Optional staging or production-safe test environment.

Includes:

- Scope workshop.
- Test account validation.
- Multi-context authenticated scan.
- Evidence review and false-positive filtering.
- JSON and HTML report.
- Findings summary.
- Delivery email and cover note.
- One walkthrough call.

Retest policy:

- One retest pass of all reported High and Critical BOLA/IDOR findings within 30 days.

Turnaround:

- Usually 4 to 7 business days after access is validated.

Exclusions:

- Admin role escalation testing unless explicitly scoped.
- Load testing or denial-of-service testing.
- Deep business logic abuse beyond direct access-control validation.

Operator notes:

- This should be the default paid offer.
- Ask for realistic test data across both users before starting.

## Tier 3: Launch Readiness Access-Control Review

Best for:

- Pre-launch products.
- Teams preparing for customer security reviews.
- Products with several user roles or sensitive API data.

Scope assumptions:

- Up to 3 API hosts or application base URLs.
- Up to 50 priority endpoints.
- 2 to 4 auth contexts.
- Defined role and ownership boundaries.
- Client engineering contact available for validation.

Includes:

- Scope workshop.
- Written test plan.
- Multi-context authenticated scan.
- Focused manual evidence review.
- JSON and HTML report.
- Executive-friendly findings summary.
- Developer reproduction notes.
- Delivery walkthrough call.
- Retest pass.
- Closeout note.

Retest policy:

- One retest pass within 45 days.
- Retest covers reported findings only, not new scope.

Turnaround:

- Usually 7 to 10 business days after access is validated.

Exclusions:

- Full enterprise penetration test.
- Compliance certification.
- Secure SDLC consulting.
- Continuous monitoring.
- Dashboard or SaaS access.

Operator notes:

- Use only when scope is clear and the client has stable test accounts.
- Do not accept this tier without written rate limits and emergency contact.

## Value framing

SentinelHunter is priced around focused access-control risk reduction, not generic vulnerability scanning. The strongest value is evidence that shows how API responses differ across users and gives developers a concrete path to reproduce and fix BOLA/IDOR issues.

## General exclusions for all tiers

- No testing without written authorization.
- No real customer data harvesting.
- No destructive writes unless explicitly approved.
- No secrets in deliverables.
- No guarantee that every vulnerability will be found.

