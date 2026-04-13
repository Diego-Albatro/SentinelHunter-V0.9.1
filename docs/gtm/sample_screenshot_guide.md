# Sample Findings Screenshot Guide

Use this guide to create screenshot-ready GTM material without committing secrets or client data.

## Which Artifacts To Capture

- HTML report summary page.
- One auth/BOLA/IDOR finding detail.
- Reproduction steps section.
- Request example section.
- Response example section.
- Evidence summary showing user statuses and response lengths.
- Session bundle manifest if explaining repeatability.

## How To Generate A Safe Demo Report

From the repo root, run the baseline self-test:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

Expected:

- Self-test passes.
- JSON report appears in `reports/`.
- HTML report appears in `reports/`.

Open the newest HTML report and capture only sanitized demo content.

## Fields That Should Be Visible

- Finding title.
- Severity.
- Affected URL or endpoint.
- Parameter.
- Summary.
- Description.
- Impact.
- Remediation.
- Reproduction steps.
- Request example with `<USER_A_TOKEN>`.
- Response example with User A and User B values.
- Evidence fields such as status, response length, length delta, and similarity.

## Fields That Must Be Redacted

- Real bearer tokens.
- Real session cookies.
- Real passwords or API keys.
- Client names unless approved.
- Private hostnames unless approved.
- Internal ticket IDs unless approved.
- Personal data.
- Full response bodies that contain sensitive data.

## JSON Screenshot Checklist

- Confirm no real token appears.
- Confirm no cookie value appears.
- Confirm `reproduction_steps` uses `<USER_A_TOKEN>` and `<USER_B_TOKEN>`.
- Confirm status and length values are populated when evidence exists.
- Confirm request examples do not duplicate query parameters.
- Confirm affected endpoint is safe to show.

## HTML Screenshot Checklist

- Show the report title and scan summary.
- Show one polished BOLA / IDOR finding.
- Show the response comparison section.
- Show remediation guidance.
- Crop out terminal paths if they reveal private operator details.
- Avoid showing unrelated local files or browser tabs.

## Recommended Captions

- "SentinelHunter compares authenticated API responses across User A and User B contexts."
- "Client-ready BOLA / IDOR finding with affected endpoint, evidence, and remediation."
- "Deterministic reproduction steps use placeholder tokens instead of real credentials."
- "Response comparison evidence helps developers validate object ownership failures."

## Storage Location Suggestion

Store sanitized screenshots outside the repo until they are reviewed:

```text
marketing_assets/
  screenshots/
    sentinelhunter_report_summary.png
    sentinelhunter_bola_finding.png
    sentinelhunter_response_comparison.png
```

If screenshots are later committed, place only sanitized images under:

```text
docs/gtm/screenshots/
```

## Replacement Guidance

Replace screenshots after major report format changes, severity wording changes, reproduction-step updates, or any update that affects the HTML report layout.

Before publishing, rerun the screenshot checklist and confirm the images still match the current generated report format.
