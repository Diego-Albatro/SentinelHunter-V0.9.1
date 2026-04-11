# Proposal Template

## Proposal: SentinelHunter API Broken Access-Control Review

Prepared for: `[Client]`

Prepared by: `[Operator]`

Date: `[YYYY-MM-DD]`

## Objective

Review approved API endpoints for broken access control, BOLA, and IDOR risks using authorized multi-user testing.

## Proposed scope

- Target hosts: `[Targets]`
- Endpoint groups: `[Endpoint groups]`
- Auth contexts: User A and User B test accounts
- Environment: `[Production / Staging / Demo]`
- Exclusions: `[Out-of-scope items]`

## Method

SentinelHunter will compare authenticated responses across User A and User B contexts, review auth-differential findings, and deliver client-ready report artifacts.

## Deliverables

- HTML report.
- JSON report.
- Findings summary.
- Report cover note.
- Retest plan.
- Optional walkthrough call.

## Timeline

- Scope confirmation: `[Date]`
- Access validation: `[Date]`
- Scan window: `[Date]`
- Delivery target: `[Date]`
- Retest window: `[Date range]`

## Commercial terms

- Tier: `[Tier]`
- Fee: `[Amount]`
- Payment terms: `[Terms]`
- Retest included: yes / no

## Assumptions

- Client provides written authorization.
- Client provides test accounts and safe test data.
- Testing remains within approved rate limits.
- No destructive testing unless separately approved.

