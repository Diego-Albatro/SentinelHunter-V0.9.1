# Bug Bounty Testing Plan

## Overview

Use this guide to run controlled SentinelHunter tests against real bug bounty targets in a safe and measurable way. The goal is to validate scanner behavior in real environments, measure signal versus noise, and collect useful data without drifting outside program scope.

This plan is for authorized, in-scope testing only.

## Where To Test

Good starting points include public bug bounty platforms such as:

- HackerOne
- Bugcrowd

Before testing any target:

- read the program scope carefully
- read the testing rules carefully
- confirm the exact asset or domain is in scope
- check whether automated scanning is allowed

If a program forbids automation or restricts scanning volume, follow those rules exactly or skip that target.

## Target Selection Criteria

Start with simpler targets so you can measure the scanner clearly before moving to harder environments.

Good early targets:

- simple public web applications
- low-complexity sites with a small attack surface
- public endpoints that do not require authentication
- programs with clear scope and clear automation rules

Avoid at first:

- login-heavy applications
- multi-step business workflows
- aggressive rate-limited targets
- targets with unclear automation rules
- anything out of scope

## Testing Workflow

1. Pick a target from a program that clearly allows your testing method.
2. Verify that the exact domain or asset is in scope.
3. Start with a quick scan and no crawl to get a low-risk baseline.
4. Review the output before increasing scan depth.
5. Move to a balanced scan if the quick scan is stable and useful.
6. Use a deep scan only when the target rules, stability, and response behavior make it reasonable.
7. Collect findings and manually validate anything that looks promising.
8. Record the run in `REAL_WORLD_VALIDATION_TRACKER.md`.
9. Use repeated runs to build a summary in `REAL_WORLD_VALIDATION_REPORT.md`.

## Example Commands

Quick baseline scan:

```bash
sentinelhunter scan -u https://target.com -m quick --no-crawl --print-findings
```

Balanced follow-up scan:

```bash
sentinelhunter scan -u https://target.com -m balanced --print-findings
```

If the target reacts poorly to traffic, reduce activity by staying on quick mode and using `--no-crawl`.

## Validation Guidance

- Always manually verify findings before treating them as real issues.
- Do not submit unverified scanner output.
- Confirm that the issue is reproducible.
- Make sure the observed behavior is still in scope and allowed by the program rules.
- Use the bug bounty report template only after you have verified the issue clearly.

## Safety And Ethics

- Respect program rules at all times.
- Avoid excessive traffic.
- Do not test out-of-scope domains or endpoints.
- Do not go beyond proof-of-concept validation.
- Stop immediately if the target becomes unstable or the program rules are unclear.

## Output Usage

After each run:

- log the run in `REAL_WORLD_VALIDATION_TRACKER.md`
- summarize repeated results in `REAL_WORLD_VALIDATION_REPORT.md`
- use `BUG_BOUNTY_REPORT_TEMPLATE.md` only for manually verified, reportable issues
