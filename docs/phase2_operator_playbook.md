# Phase 2 Operator Playbook

This playbook is the repeatable path from interested prospect to delivered SentinelHunter report.

## Required repo paths

- Service offer: `docs/service_offer.md`
- Scope template: `docs/templates/scan_scope_template.md`
- Engagement workflow: `docs/engagement_workflow.md`
- Pricing tiers: `docs/pricing_tiers.md`
- Outreach templates: `docs/templates/outreach_messages.md`
- Delivery templates: `docs/templates/`
- Generated reports: `reports/`
- Stability workflow: `docs/STABILITY_WORKFLOW.md`

## Required client inputs

- Written authorization.
- Target URL or API host.
- In-scope and out-of-scope endpoint list.
- User A test account.
- User B test account.
- Optional third role if scoped.
- Allowed testing hours.
- Rate limits and emergency contact.
- Safe test data that can be viewed by the operator.

## Operator sequence

### 1. Qualify the prospect

Use:

- `docs/service_offer.md`
- `docs/templates/outreach_messages.md`
- `docs/templates/intake_questionnaire.md`

Exit criteria:

- The prospect has an API with user-owned resources.
- They can provide at least two test users.
- They understand this is focused BOLA/IDOR testing.

### 2. Confirm scope

Use:

- `docs/templates/scan_scope_template.md`
- `docs/templates/statement_of_work_template.md`

Exit criteria:

- Scope is written.
- Authorization is written.
- Rate limits are written.
- Accounts are approved for testing.

### 3. Collect access safely

Rules:

- Store tokens and cookies outside the repo.
- Never commit real client cookies or bearer tokens.
- Use placeholder names in notes, such as `<USER_A_TOKEN>` and `<USER_B_TOKEN>`.
- If cookies are exported to files, keep them in an engagement working folder outside version control.

Example local working layout outside the repo:

```text
client_work/
  client_name/
    scope.md
    secrets/
      user_a_context.json
      user_b_context.json
    delivery/
```

### 4. Validate the scanner

Run the current baseline self-test from the repo root:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

Expected:

- `Summary: 18 passed, 0 failed`
- JSON report generated in `reports/`
- HTML report generated in `reports/`

### 5. Run the scoped client scan

For the current Phase 2 pilot workflow, use the validated multi-context runner path:

```powershell
python tools\self_test.py --target https://api.client-example.test --user-a-cookies path\to\user_a_context.json --user-b-cookies path\to\user_b_context.json
```

Notes:

- This command reuses the existing multi-context path that generates JSON and HTML reports.
- Replace the target and context files with authorized client test inputs.
- Keep secrets outside the repository.
- A dedicated product CLI contract is a later product packaging task, not a Phase 2 service-launch dependency.

Optional single-context CLI smoke scan:

```powershell
sentinelhunter scan -u https://api.client-example.test -m balanced --report-formats json,html --auth-header "Authorization: Bearer <USER_A_TOKEN>"
```

Use this only as a supplemental smoke test. It does not replace the multi-user differential service workflow.

### 6. Confirm report artifacts

Reports are written to:

```text
reports/
  report_<scan_id>.json
  report_<scan_id>.html
```

Check:

- JSON exists.
- HTML exists.
- Findings are present.
- Auth/BOLA/IDOR findings include `request_example`.
- Auth/BOLA/IDOR findings include `response_example`.
- Reproduction steps use `<USER_A_TOKEN>` and `<USER_B_TOKEN>`.
- No real bearer tokens appear in the report.
- No out-of-scope endpoint is included.

### 7. Review findings

For each auth finding:

- Confirm endpoint is in scope.
- Confirm severity is reasonable.
- Confirm evidence includes per-user status and response length when available.
- Confirm reproduction steps are deterministic.
- Confirm remediation is actionable.
- Remove any finding that cannot be defended.

### 8. Build delivery package

Create:

```text
SentinelHunter_<ClientName>_<YYYY-MM-DD>_Delivery/
  01_cover_note.md
  02_findings_summary.md
  03_report.html
  04_report.json
  05_retest_plan.md
```

Use templates:

- `docs/templates/report_cover_note.md`
- `docs/templates/findings_summary_template.md`
- `docs/templates/retest_template.md`
- `docs/templates/delivery_email_template.md`
- `docs/templates/client_handoff_checklist.md`

### 9. Deliver

Send:

- Delivery email.
- HTML report.
- JSON report.
- Cover note.
- Findings summary.
- Retest instructions.

Offer:

- 30 minute walkthrough for High or Critical issues.
- Retest scheduling if included in the tier.

### 10. Close out

Checklist:

- Client confirms receipt.
- Retest window recorded.
- Temporary secrets deleted or archived securely outside the repo.
- Reports stored in the engagement delivery folder.
- Lessons learned captured.

## Common failure points

- Expired tokens: ask client to refresh User A and User B contexts.
- User A and User B are not distinct: request accounts with different owned records.
- No findings: confirm endpoints contain user-owned data and are in scope.
- Rate limiting: reduce scope or scan window; do not bypass controls without approval.
- Report contains unknown evidence values: inspect source evidence and do not overstate.
- Report contains out-of-scope endpoint: remove from delivery and update scope notes.

## Repeatable operator checklist

- Prospect qualified.
- Scope approved.
- Accounts collected.
- Secrets stored outside repo.
- Self-test passes.
- Client scan run.
- JSON and HTML generated.
- Findings reviewed.
- Delivery pack assembled.
- Client delivery sent.
- Retest plan agreed.
- Closeout complete.

