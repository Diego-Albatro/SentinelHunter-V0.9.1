# SentinelHunter Demo Script

Use this script to run a short, consistent SentinelHunter demo without improvising the story.

## Demo Setup Checklist

- Confirm the demo target is authorized.
- Confirm User A and User B contexts are safe demo accounts.
- Confirm no real bearer tokens will be shown.
- Run the baseline self-test before the call when possible.
- Have the latest HTML report ready.
- Have the JSON report ready only if the audience is technical.
- Have the session bundle command ready if packaging is part of the demo.
- Close unrelated terminals, logs, and files.

## 5-Minute Demo Flow

1. Open with the access-control problem.
2. Explain multi-user auth differential analysis in one sentence.
3. Show the scan command or config-driven workflow.
4. Show the HTML report.
5. Walk through one BOLA / IDOR finding.
6. Show reproduction steps and response comparison.
7. Close with the pilot CTA.

## 10-Minute Demo Flow

1. Confirm the audience cares about authenticated API access control.
2. Explain the risk of direct object references and missing ownership checks.
3. Show the recommended command:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

4. Explain that client runs use authorized target URLs and safe test contexts.
5. Show stage and auth-diff summary logs, not noisy raw internals.
6. Open the HTML report from `reports/`.
7. Walk through one auth/BOLA/IDOR finding.
8. Point out affected URL, parameter, severity, evidence, and remediation.
9. Show the reproducible session bundle flow:

```powershell
python tools\package_scan_session.py --report-json reports\report_<scan_id>.json --out-dir bundles --zip
```

10. Close by offering a focused pilot scan.

## Opening Talk Track

"SentinelHunter focuses on one high-impact API question: can one authenticated user access resources that should belong to another user? Instead of only testing a single logged-in session, it compares API responses across separate user contexts and packages the evidence into a report developers can reproduce."

## Scanner Run Explanation

"The scanner runs against an authorized target, uses separate User A and User B contexts, replays selected endpoints, and looks for meaningful authenticated response differences. The goal is not to generate noise. The goal is to produce defensible broken-access-control evidence."

## Report Walkthrough Talk Track

"This finding shows the affected endpoint, the tested object identifier, the response observed as User A, the response observed as User B, and the resulting difference. The reproduction steps use placeholder tokens so the report is safe to share, while still being specific enough for a developer to validate."

## Explaining Auth Differential Analysis Simply

"If User A owns a record and User B should not be able to access it, the API should enforce that on the server. SentinelHunter compares what each user receives from the same endpoint or manipulated object reference. When the responses differ in a meaningful way, that becomes evidence for manual review."

## Explaining BOLA / IDOR To Non-Specialists

"This is the API version of someone changing an ID in a URL or request and seeing another customer's data. Authentication may still work, but authorization fails because the server does not verify ownership of the requested object."

## What Not To Show

- Real bearer tokens.
- Real session cookies.
- Customer secrets.
- Unapproved customer records.
- Experimental features outside the agreed scope.
- Raw logs that do not support the story.
- Unreviewed findings.

## Fallback Script If Localhost Or Self-Test Is Unavailable

"The live target is not available in this environment, so I will show the generated report and session bundle from the last validated run. The important part is the workflow: authorized scope, two user contexts, differential scan, reviewed findings, and client-ready delivery artifacts."

Then show:

- HTML report in `reports/`.
- JSON report in `reports/`.
- Session bundle manifest if available.
- Phase 2 delivery templates.

## Closing CTA

"A good next step is a focused pilot against one API host and two test accounts. We can keep the scope small, validate the highest-risk user-owned endpoints, and deliver a report your developers can reproduce."

## Demo Follow-Up

Send:

- Capability sheet: [capability_sheet.md](capability_sheet.md)
- Service offer: [../service_offer.md](../service_offer.md)
- Scope template: [../templates/scan_scope_template.md](../templates/scan_scope_template.md)
- Pilot offer: [pilot_offer.md](pilot_offer.md)
