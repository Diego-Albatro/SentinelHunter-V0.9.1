# SentinelHunter Landing Page Copy

Use this copy as the starting point for a simple public landing page, one-page site, or pilot offer page.

## Hero

### Headline

Find broken API access controls before they become customer data exposure.

### Subheadline

SentinelHunter tests authenticated APIs for BOLA, IDOR, and broken access control by comparing how the same endpoints respond across separate user accounts.

### Primary CTA

Book a 20-minute API access-control review.

### Secondary CTA

Request a focused BOLA / IDOR pilot scan.

## Who This Is For

- SaaS teams with authenticated customer-facing APIs.
- Product teams exposing user-owned resources such as profiles, orders, addresses, cards, baskets, tickets, or documents.
- Engineering and security teams preparing for launch, customer security review, bug bounty intake, or compliance readiness.
- Founders who need focused access-control validation before investing in a larger penetration test.

## The Core Problem

Most API security checks answer a broad question: does the endpoint look vulnerable?

SentinelHunter focuses on a sharper question: can one authenticated user access data or actions that should belong to another user?

Broken Object Level Authorization and IDOR flaws often hide behind valid logins, normal HTTP responses, and endpoints that look healthy in single-user testing. They can expose customer records even when authentication appears to work.

## What SentinelHunter Does

SentinelHunter runs focused API broken-access-control testing using multiple authorized user contexts. It compares User A, User B, and unauthenticated behavior to identify endpoints that return meaningful response differences when object identifiers are manipulated.

The output is designed for delivery, not just detection: each auth-related finding includes affected endpoint details, request examples, response comparison evidence, reproduction steps, business impact, and remediation guidance.

## Why BOLA / IDOR Matters

BOLA and IDOR issues are dangerous because they can allow a valid user to access another user's records without needing malware, phishing, or advanced exploitation. A single missing server-side ownership check can expose profiles, orders, addresses, payment-related metadata, support tickets, or account settings.

For teams building APIs, this risk is especially easy to miss when testing only verifies that a logged-in user can access their own data.

## Differentiator

### Multi-user auth differential analysis

SentinelHunter does not rely only on one authenticated session. It compares responses across separate authorized user contexts and highlights cases where the same endpoint behaves differently for manipulated object identifiers.

This makes the evidence easier to explain:

- User A request.
- User B request.
- Status and response length comparison.
- Similarity and length delta.
- Reproduction steps using placeholder tokens.
- Remediation guidance focused on server-side ownership validation.

## What The Service Checks

- User-owned API resources exposed through direct object references.
- Horizontal access-control issues between normal users.
- Endpoints that return another user's data when identifiers are changed.
- Authenticated response differences that suggest missing ownership checks.
- Routes where unauthenticated and authenticated behavior indicates weak access enforcement.

## What The Client Receives

- Scoped API broken-access-control test.
- JSON report.
- HTML report.
- Findings summary.
- Reproduction steps for auth/BOLA/IDOR findings.
- Request and response examples using safe placeholders.
- Business impact and remediation guidance.
- Optional retest note when included in the engagement.
- Session bundle for later review when packaged by the operator.

## Safe Proof-Style Section

In authorized multi-user testing, SentinelHunter can compare the same API endpoint across separate test accounts and produce evidence showing how responses differ by user context.

Example evidence fields include:

- User A status and response length.
- User B status and response length.
- Length delta.
- Similarity score.
- Affected endpoint.
- Tested parameter or object identifier.
- Deterministic reproduction steps.

This section should be replaced with sanitized screenshots from an approved demo or client-approved report before public use.

## CTA Options

- Book a 20-minute fit call.
- Send a test API scope.
- Request a BOLA / IDOR pilot scan.
- Ask for the sample report pack.
- Schedule a technical walkthrough.

## FAQ

### Is this a full penetration test?

No. SentinelHunter is focused API broken-access-control testing. It is designed to validate BOLA, IDOR, and related authorization risks quickly and with clear evidence.

### What access is required?

At minimum, the operator needs written authorization, the target API host, scope boundaries, and two safe test accounts with different owned records.

### Do you need production data?

No. Test accounts should use safe test data whenever possible. The goal is to prove authorization behavior without collecting sensitive customer data.

### Will the report contain real tokens?

No. Delivery reports should use placeholders such as `<USER_A_TOKEN>` and `<USER_B_TOKEN>`.

### What do developers receive?

Developers receive affected endpoints, reproduction steps, request/response examples, evidence summaries, and remediation guidance focused on server-side object ownership checks.

### What happens after fixes?

If retesting is included, the operator reruns the scoped checks and provides a retest note showing whether the finding appears fixed.

## Concise Landing Page Version

### Headline

Focused BOLA / IDOR testing for authenticated APIs.

### Subheadline

SentinelHunter compares API responses across separate user accounts to find broken object-level authorization issues that generic single-user scans often miss.

### Body

If your API exposes user-owned records, a missing ownership check can let one valid user access another user's data. SentinelHunter runs authorized multi-user testing, reviews the evidence, and delivers client-ready JSON and HTML reports with reproduction steps, impact, and remediation.

### CTA

Book a 20-minute review or request a focused pilot scan.
