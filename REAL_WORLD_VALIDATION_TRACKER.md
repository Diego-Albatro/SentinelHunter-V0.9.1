# Real-World Validation Tracker

Use this tracker to record SentinelHunter runs against real, authorized bug bounty or research targets. Keep entries limited to in-scope testing, and manually verify findings before treating anything as reportable.

The goal is to track scanner stability, finding quality, false-positive patterns, and overall usefulness across repeated real-world runs.

## Run Log

Add one row per target run.

| Date | Platform / Program | Target / Domain | Scan Mode | Crawl | Findings Count | Validated Findings | False Positives | Interesting Observations | Stability Issues | Reportable Issues Found? | Notes / Follow-Up |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `<yyyy-mm-dd>` | `<platform-or-program>` | `<target-domain>` | `<quick / balanced / deep>` | `<crawl / no-crawl>` | `<count>` | `<count>` | `<count>` | `<short-observation>` | `<none-or-issue>` | `<yes / no>` | `<follow-up-notes>` |

## Detailed Notes

Use this section when a run needs more context than the table can hold.

### Target Review

- Date: `<yyyy-mm-dd>`
- Platform / Program: `<platform-or-program>`
- Target / Domain: `<target-domain>`
- Scan mode: `<quick / balanced / deep>`
- Crawl setting: `<crawl / no-crawl>`
- Findings count: `<count>`
- Validated findings count: `<count>`
- False positives count: `<count>`
- Interesting observations: `<observations>`
- Stability issues: `<none-or-issue>`
- Reportable issues found: `<yes / no>`
- Notes / Follow-up: `<notes>`

## Evaluation Prompts

- Recurring false-positive patterns: `<patterns-you-keep-seeing>`
- Strongest finding categories: `<where-the-tool-performs-best>`
- Weakest areas: `<where-manual-follow-up-is-still-doing-most-of-the-work>`
- Stability trends: `<crashes-slowdowns-or-consistent-behavior>`
- Overall usefulness on real targets: `<brief-assessment>`
- Ready for more buyers or testers?: `<yes / not yet / needs-more-validation>`
