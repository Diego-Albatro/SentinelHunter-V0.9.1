# SentinelHunter Capability Sheet

## Overview

SentinelHunter is a focused API broken-access-control testing service and operator workflow for finding BOLA, IDOR, and related authorization issues in authenticated APIs.

It uses multi-user auth differential analysis to compare how API endpoints behave across separate authorized user contexts, then packages findings into client-ready JSON and HTML reports.

## Who It Is For

- SaaS teams with authenticated customer-facing APIs.
- Product teams that expose user-owned records.
- Engineering teams preparing for launch, security review, or customer due diligence.
- Security teams that want a focused BOLA / IDOR pilot before broader testing.

## Problems Detected

- Broken Object Level Authorization.
- Insecure Direct Object References.
- Missing server-side ownership checks.
- Horizontal authorization flaws between normal users.
- API responses that reveal user-specific data across account boundaries.

## Methodology Summary

1. Confirm written scope and authorization.
2. Collect safe User A and User B test contexts.
3. Validate the scanner and demo workflow.
4. Run a scoped authenticated scan.
5. Compare multi-user response behavior.
6. Review evidence before delivery.
7. Deliver JSON, HTML, and summary artifacts.
8. Retest fixed findings when included.

## Engagement Inputs Required

- Target API host or base URL.
- In-scope endpoint groups.
- Out-of-scope endpoint groups.
- User A test account.
- User B test account.
- Allowed testing window.
- Rate limits or traffic restrictions.
- Emergency contact.
- Written authorization.

## Deliverables

- Client-ready HTML report.
- Machine-readable JSON report.
- Findings summary.
- Reproduction steps for BOLA / IDOR findings.
- Request and response examples using placeholder tokens.
- Business impact and remediation guidance.
- Optional retest note.
- Optional reproducible session bundle.

## Sample Output Description

A typical auth-related finding includes:

- Affected endpoint.
- Tested object identifier or parameter.
- User A response status and length.
- User B response status and length.
- Length delta and similarity value when available.
- Severity.
- Business impact.
- Recommended remediation.
- Deterministic reproduction steps.

## Recommended Pilot Scope

Start with one authenticated API surface that contains user-owned resources, such as:

- `/api/users`
- `/api/profile`
- `/api/orders`
- `/api/address`
- `/api/cards`
- `/api/basket`
- `/api/support`

Recommended pilot size:

- One API host.
- Two normal user accounts.
- One to three endpoint groups.
- Non-destructive testing only.
- JSON and HTML delivery.

## Limitations And Assumptions

- SentinelHunter requires authorized testing.
- Test accounts should contain safe test data.
- The service does not replace a full penetration test.
- Source code review is not included unless separately scoped.
- Destructive testing is excluded unless explicitly authorized.
- Findings are reviewed by the operator before client delivery.

## Next Step

Send the API host, endpoint groups, and two approved test user contexts using the scan scope template:

- [Scan scope template](../templates/scan_scope_template.md)

For a product run, follow:

- [Phase 4 setup quickstart](../setup_quickstart.md)
- [Phase 4 demo workflow](../demo_workflows.md)
