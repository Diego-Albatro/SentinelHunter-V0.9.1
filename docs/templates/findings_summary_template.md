# Findings Summary Template

## Executive summary

SentinelHunter identified `[count]` findings in the approved scope. The review focused on broken access control, BOLA, and IDOR behavior across authorized user contexts.

## Findings table

| ID | Severity | Title | Endpoint | Status | Owner |
| --- | --- | --- | --- | --- | --- |
| SH-001 | High | `[Finding title]` | `[Endpoint]` | Open | `[Client owner]` |

## Priority findings

### SH-001: `[Finding title]`

- Severity: `[High / Critical]`
- Endpoint: `[Endpoint]`
- Parameter: `[Parameter]`
- Business impact: `[Short impact]`
- Evidence summary: `[User A vs User B status, response length, similarity, or length delta]`
- Recommended fix: `[Server-side ownership validation / return 403 / avoid predictable IDs]`
- Retest needed: yes / no

## Common remediation themes

- Enforce server-side object ownership checks.
- Validate requested resources against the authenticated user.
- Return HTTP 403 for unauthorized cross-user access.
- Avoid relying on client-side hidden fields or predictable IDs.
- Add regression tests for User A vs User B access attempts.

## Retest plan

Retest will verify only the findings listed in this summary unless scope is expanded in writing.

