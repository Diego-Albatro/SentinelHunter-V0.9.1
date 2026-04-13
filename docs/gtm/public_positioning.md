# SentinelHunter Public Positioning

## One-Line Positioning

SentinelHunter finds broken object-level authorization in authenticated APIs by comparing responses across separate user contexts.

## Short Positioning

SentinelHunter is a focused API broken-access-control testing workflow for BOLA, IDOR, and missing ownership checks. It uses multi-user auth differential analysis and produces client-ready evidence that developers can reproduce.

## Longer Positioning

SentinelHunter helps teams validate whether authenticated API users can access resources that should belong to other users. Instead of relying only on a single session or broad scanner output, it compares authorized User A and User B contexts, highlights meaningful response differences, and packages reviewed findings into JSON and HTML reports.

## Buyer-Friendly Problem Statement

Authentication confirms who a user is. Authorization confirms what that user is allowed to access. Many API failures happen in the second layer: a valid user changes an object ID and receives another user's data because the server did not enforce ownership.

## Differentiation Pillars

- Focused on BOLA, IDOR, and broken access control.
- Uses multi-user auth context comparison.
- Produces evidence with user-by-user response details.
- Generates deterministic reproduction steps.
- Supports service delivery and product-style session packaging.

## What To Avoid Saying

- Do not say SentinelHunter finds every API vulnerability.
- Do not claim compliance certification.
- Do not claim breach prevention.
- Do not claim production-safe testing without confirming scope and rate limits.
- Do not imply testing can happen without written authorization.

## Preferred Language

- "Focused API broken-access-control testing."
- "Multi-user auth differential analysis."
- "Client-ready evidence."
- "Authorized test accounts."
- "Server-side ownership validation."
- "BOLA / IDOR pilot scan."
