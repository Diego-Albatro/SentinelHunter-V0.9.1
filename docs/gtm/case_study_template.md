# SentinelHunter Case Study Template

Use this only with client approval or fully anonymized demo data. Do not claim customer results, revenue impact, breach prevention, or compliance outcomes unless they are documented and approved.

## Case Study Title

`<Client or anonymized company>` validates API object-level authorization with SentinelHunter

## Client Placeholder

- Client: `<CLIENT_NAME or anonymized descriptor>`
- Industry: `<INDUSTRY>`
- Environment: `<staging / production-like / authorized demo / pilot>`
- Date: `<YYYY-MM-DD>`
- Prepared by: `<OPERATOR_NAME>`

## Problem

`<CLIENT_NAME>` wanted to validate whether authenticated API users could access resources belonging to other users by manipulating object identifiers or calling user-owned endpoints directly.

## Scope

- API host: `<API_HOST>`
- Endpoint groups: `<ENDPOINT_GROUPS>`
- User contexts: `<USER_A_ROLE>`, `<USER_B_ROLE>`
- Exclusions: `<OUT_OF_SCOPE_ITEMS>`
- Testing window: `<TESTING_WINDOW>`
- Data handling notes: `<SAFE_TEST_DATA_NOTES>`

## Methodology

SentinelHunter was run with authorized test accounts representing separate user contexts. The scan compared API responses across those contexts and reviewed findings for BOLA, IDOR, and broken-access-control behavior.

The operator validated report artifacts before delivery and removed any out-of-scope or unsupported findings.

## Findings Summary

| Severity | Finding Type | Count | Notes |
| --- | --- | --- | --- |
| Critical | `<TYPE>` | `<COUNT>` | `<SUMMARY>` |
| High | `<TYPE>` | `<COUNT>` | `<SUMMARY>` |
| Medium | `<TYPE>` | `<COUNT>` | `<SUMMARY>` |

## Sample BOLA / IDOR Finding Narrative

SentinelHunter identified that endpoint `<AFFECTED_ENDPOINT>` returned materially different authenticated responses when tested across separate user contexts with manipulated object identifier `<PARAMETER>=<VALUE>`.

The evidence showed:

- User A status: `<STATUS_USER_A>`
- User B status: `<STATUS_USER_B>`
- User A response length: `<USER_A_LENGTH>`
- User B response length: `<USER_B_LENGTH>`
- Length delta: `<LENGTH_DELTA>`
- Similarity: `<SIMILARITY>`

This behavior suggested that object ownership checks should be reviewed for the affected endpoint.

## Business Impact

`<IMPACT_TEXT>`

Example wording:

If confirmed, this issue could allow an authenticated user to access or enumerate records associated with another account, resulting in sensitive data exposure and privacy risk.

## Remediation Summary

`<REMEDIATION_TEXT>`

Example wording:

The client should validate object ownership on the server side for every request, ensure requested resources belong to the authenticated user, and return HTTP 403 for unauthorized access attempts.

## Retest Outcome

- Retest date: `<YYYY-MM-DD>`
- Retest status: `<fixed / partially fixed / still reproducible / not retested>`
- Evidence: `<RETEST_EVIDENCE_SUMMARY>`
- Remaining work: `<REMAINING_WORK>`

## Before / After

### Before

`<BEFORE_STATE>`

### After

`<AFTER_STATE>`

## Safe Anonymization Guidance

- Replace company names with approved public names or anonymized labels.
- Replace real endpoints with sanitized representative paths unless public disclosure is approved.
- Remove tokens, cookies, internal IDs, and customer data.
- Use `<USER_A_TOKEN>` and `<USER_B_TOKEN>` placeholders.
- Avoid screenshots containing secrets, personal data, or private hostnames.
- Get written approval before using a client-identifiable case study.

## Rules For Not Overstating Results

- Do not call a finding exploited unless exploitation was authorized and validated.
- Do not claim breach prevention.
- Do not claim compliance certification.
- Do not claim customer impact without evidence.
- Do not present moderate evidence as confirmed critical impact.
- Clearly distinguish observed behavior from inferred risk.
