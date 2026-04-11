# SentinelHunter Engagement Workflow

## Workflow states

Use these states for every engagement:

1. Lead received
2. Scope requested
3. Scope approved
4. Access collected
5. Environment validated
6. Scan executed
7. Evidence reviewed
8. Report prepared
9. Report delivered
10. Retest requested
11. Retest delivered
12. Closed

Do not run testing until the engagement reaches `Scope approved` and `Access collected`.

## 1. Lead intake

Collect:

- Company and primary contact.
- Target product or API.
- Reason for testing.
- Desired timeline.
- Production, staging, or demo environment.
- Whether two separate test users can be provided.
- Any high-risk endpoints the client already worries about.

Operator output:

- Create an engagement folder outside the repo for client secrets and working notes.
- Send the intake questionnaire or scan scope template.
- Do not request real customer data.

## 2. Scope confirmation

Confirm:

- Target URLs and API hosts.
- In-scope endpoint groups.
- Explicit out-of-scope endpoints.
- Allowed test accounts and roles.
- Allowed hours and rate limits.
- Whether data-changing requests are allowed.
- Emergency stop contact.
- Written authorization.

Handoff state:

- Move to `Scope approved` only after written authorization is received.

## 3. Access collection

Request:

- User A test account.
- User B test account.
- Optional lower-privilege or unauthenticated role.
- Cookie or bearer token capture instructions.
- Login expiry expectations.
- MFA constraints.

Operator rules:

- Store tokens/cookies outside the repo.
- Use placeholders in docs and deliverables.
- Never paste real bearer tokens into reports, templates, tickets, or commits.
- Validate that User A and User B are distinct accounts.

## 4. Environment validation

Check:

- Target resolves and is reachable.
- Accounts can authenticate.
- User A and User B see different user-owned resources.
- The target can tolerate the agreed rate limit.
- The current SentinelHunter self-test passes locally.

Validation command:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

For a client target, replace the URL and cookie files with authorized client-provided test context files.

Handoff state:

- Move to `Environment validated` only when auth contexts work and the operator can generate a report locally.

## 5. Pre-scan checklist

- Written authorization saved.
- Scope file completed.
- Rate limit confirmed.
- User A and User B contexts available.
- Test accounts contain safe test data.
- Emergency contact available.
- Local working tree is known and stable.
- Prior reports archived or clearly separated.
- No real secrets stored in docs or templates.

## 6. Scan execution workflow

Baseline validation:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

Client run pattern:

```powershell
python tools\self_test.py --target https://api.client-example.test --user-a-cookies path\to\user_a_context.json --user-b-cookies path\to\user_b_context.json
```

Expected output:

- Process exit passes.
- Findings count is greater than zero when issues are detected.
- JSON and HTML reports are written to `reports/`.
- Auth context sanity is logged.
- Auth findings include per-user status and response length evidence when available.

## 7. Evidence review workflow

For each auth/BOLA/IDOR finding:

- Confirm the endpoint is in scope.
- Confirm the finding uses placeholder tokens only.
- Check `request_example`.
- Check `response_example`.
- Check `reproduction_steps`.
- Verify that real values are shown when evidence exists.
- Remove any accidental sensitive data from notes.
- Decide whether the finding is client-ready, needs manual validation, or should be excluded.

Do not inflate severity manually. Keep the scanner's current severity split unless manual validation proves a stronger issue.

## 8. Report preparation workflow

Prepare:

- Generated JSON report.
- Generated HTML report.
- Report cover note.
- Findings summary.
- Delivery email.
- Retest instructions.

Package naming:

```text
SentinelHunter_<ClientName>_<YYYY-MM-DD>_Delivery/
```

Suggested contents:

```text
01_cover_note.md
02_findings_summary.md
03_report.html
04_report.json
05_retest_plan.md
```

## 9. Client delivery workflow

Send:

- Short delivery email.
- Scope reminder.
- Report artifacts.
- Top findings summary.
- Recommended fix order.
- Retest policy.
- Next-step CTA.

Offer a walkthrough call for any High or Critical finding.

## 10. Revision and retest workflow

When the client requests a retest:

- Confirm fixes deployed.
- Confirm same target and accounts are still valid.
- Re-run the agreed scan scope.
- Compare old and new finding IDs/endpoints.
- Mark each finding as fixed, still present, changed, or not retested.
- Send the retest note.

## 11. Rollback and issue handling

Stop testing if:

- The client asks you to stop.
- Target stability degrades.
- Account lockout occurs.
- Unexpected production data appears.
- Testing appears outside approved scope.
- Rate limits or WAF alerts trigger unexpectedly.

After stopping:

- Notify the client contact.
- Record the time and reason.
- Preserve logs and reports.
- Resume only after explicit approval.

## 12. Closeout checklist

- Reports delivered.
- Client confirms receipt.
- Retest path explained.
- Temporary secrets removed from local working area.
- Engagement notes archived outside the repo.
- Lessons learned added to the internal operator notes if needed.
- Status set to `Closed`.

