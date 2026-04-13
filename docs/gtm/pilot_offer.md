# SentinelHunter Pilot Offer

## Pilot Goal

Answer one focused question:

Can one authenticated user access API resources that should belong to another user?

## Recommended Pilot Scope

- One API host.
- Two authorized test users.
- One to three endpoint groups.
- Non-destructive testing.
- Safe test data only.
- JSON and HTML report delivery.
- Optional retest after fixes.

## Best-Fit Endpoint Groups

- User profiles.
- Addresses.
- Orders.
- Baskets or carts.
- Cards or payment-related metadata.
- Tickets, complaints, or support records.
- Account settings.
- Documents or files owned by users.

## Required Client Inputs

- Written authorization.
- Target base URL.
- User A context.
- User B context.
- In-scope endpoint groups.
- Out-of-scope endpoint groups.
- Allowed testing hours.
- Rate limits.
- Emergency contact.

## Pilot Deliverables

- HTML report.
- JSON report.
- Findings summary.
- Reproduction steps.
- Request and response examples.
- Remediation guidance.
- Retest note if included.
- Optional session bundle.

## Pilot Boundaries

- No destructive testing.
- No brute force.
- No social engineering.
- No production data extraction beyond minimum approved proof.
- No testing outside the written scope.
- No real tokens in delivered report text.

## Suggested Pilot CTA

"If you can provide two safe test accounts and one API host, we can run a focused BOLA / IDOR pilot and deliver a reproducible report your developers can act on."
