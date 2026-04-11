# Delivery Email Template

Subject: SentinelHunter API access-control report for [Client]

Hi [Name],

The SentinelHunter API broken-access-control review for [Client] is complete.

Attached or linked are:

- HTML report: `[report_file.html]`
- JSON report: `[report_file.json]`
- Findings summary: `[findings_summary.md]`
- Cover note: `[cover_note.md]`
- Retest plan: `[retest_plan.md]`

The review focused on BOLA, IDOR, and broken access-control behavior across the approved scope. Reproduction steps use placeholders such as `<USER_A_TOKEN>` and `<USER_B_TOKEN>` so no real credentials are included in the report.

Recommended next steps:

1. Review High and Critical findings first.
2. Confirm ownership checks on affected endpoints.
3. Apply server-side authorization validation.
4. Share fixes for retest within the agreed retest window.

I can also walk through the findings with your engineering team if helpful.

Best,

[Operator Name]

