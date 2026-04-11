# SentinelHunter Scan Scope Template

Use this template before any testing starts. Testing must not begin until authorization and scope are complete.

## Engagement details

- Client:
- Primary contact:
- Technical contact:
- Emergency stop contact:
- Target environment: production / staging / demo / other
- Desired scan window:
- Time zone:
- Engagement tier:

## Authorization checklist

- [ ] Written authorization received.
- [ ] Testing dates approved.
- [ ] In-scope hosts approved.
- [ ] Out-of-scope hosts documented.
- [ ] Rate limits approved.
- [ ] Test accounts approved.
- [ ] Data-changing actions approved or prohibited.
- [ ] Emergency stop contact confirmed.
- [ ] Client confirms test accounts do not contain real customer-sensitive data.

## Target URLs and API hosts

List each target exactly as it should be tested.

| Target | Environment | Notes |
| --- | --- | --- |
| `https://api.example.test` | staging | Primary API |
| `https://app.example.test` | staging | Frontend seed URL if needed |

## Authentication contexts needed

At minimum provide two distinct users.

| Context | Purpose | Account owner | Access level | Provided as |
| --- | --- | --- | --- | --- |
| User A | Owns sample records | Client | Normal user | Cookie file / bearer token |
| User B | Different user boundary | Client | Normal user | Cookie file / bearer token |
| Optional User C | Lower privilege or role comparison | Client | Optional | Cookie file / bearer token |

Do not paste real secrets into this document. Use placeholders such as `<USER_A_TOKEN>`.

## Accounts to provide

- User A username or label:
- User B username or label:
- Optional User C username or label:
- MFA handling:
- Session expiry:
- Login URL:
- Password reset constraints:

## Required test data

User-owned records should exist for both User A and User B where applicable.

Examples:

- Profile record.
- Address record.
- Basket or cart item.
- Order or invoice.
- Support ticket or complaint.
- Card or payment test record.
- Feedback or comment.

## In-scope endpoints

| Endpoint or path | Method | Ownership boundary | Notes |
| --- | --- | --- | --- |
| `/api/Users` | GET | User profile | BOLA/IDOR priority |
| `/api/Orders` | GET | User order data | Optional |

## Out-of-scope endpoints

| Endpoint or path | Reason |
| --- | --- |
| `/api/admin` | Not approved |
| `/api/payments/charge` | Data-changing |

## Restrictions

- Allowed testing hours:
- Maximum request rate:
- Maximum scan duration:
- Destructive actions allowed: yes / no
- Data modification allowed: yes / no
- Production testing allowed: yes / no
- WAF or alerting contacts:
- IP allowlisting required:

## Required client inputs

- [ ] Target URLs.
- [ ] User A test context.
- [ ] User B test context.
- [ ] In-scope endpoints.
- [ ] Out-of-scope endpoints.
- [ ] Rate limits.
- [ ] Emergency contact.
- [ ] Written authorization.

## Assumptions

- Testing is limited to BOLA, IDOR, and broken access-control behavior.
- SentinelHunter reports are evidence-based, not a full compliance certification.
- Findings are validated against available test accounts and approved endpoints.
- Retest covers reported findings only unless scope is expanded.

## Exclusions

- Denial-of-service testing.
- Credential attacks.
- Social engineering.
- Source code audit.
- Production data harvesting.
- Unapproved data-changing requests.

## Approval

Client approval:

- Name:
- Role:
- Date:
- Signature or written approval reference:

Operator approval:

- Name:
- Date:
- Notes:

