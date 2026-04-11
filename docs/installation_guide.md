# SentinelHunter Installation Guide

This guide prepares another operator to run SentinelHunter from a clean checkout.

## Prerequisites

- Python 3.9 or newer.
- Git.
- Network access to the authorized target.
- A valid SentinelHunter license key.
- For multi-context auth testing, two distinct authorized user contexts.

## Repository Setup

```powershell
git clone https://github.com/Diego-Albatro/SentinelHunter-V0.9.1.git
cd SentinelHunter-V0.9.1
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

If editable install is not desired, install dependencies directly:

```powershell
python -m pip install -r requirements.txt
```

## License Setup

Check license state:

```powershell
python -m core.scanner license status
```

Activate a provided key:

```powershell
python -m core.scanner license activate <LICENSE_KEY>
```

Development-only local validation can use:

```powershell
python -m core.scanner license issue-dev --customer "Local Test"
```

## Auth File Expectations

Auth context files must be JSON. Use placeholders in templates and keep real values outside committed files.

Example User A file:

```json
{
  "authorization": "Bearer <USER_A_TOKEN>",
  "cookies": {
    "session": "<USER_A_SESSION_COOKIE>"
  }
}
```

For real engagements, collect only authorized test accounts and rotate or revoke test tokens after the engagement.

## Baseline Self-Test

Use the baseline self-test to confirm Phase 1 through Phase 3 behavior still works:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

Expected result:

- `Summary: 18 passed, 0 failed`
- JSON and HTML reports saved under `reports`

## Config Smoke Test

Use the included no-secret local config:

```powershell
python -m core.scanner scan --config configs/demo_localhost_scan.json
```

Expected result:

- Config load log appears.
- Scan completes.
- Reports are written under `reports/config_demo`.

## Common Setup Failures

- Invalid license: run `license status`, then activate the correct key.
- Target placeholder accidentally used: replace `https://api.example.test` with a real authorized URL.
- PowerShell treats angle brackets specially: do not type literal `<target>` in commands.
- Missing auth context: verify both User A and User B files are valid JSON and contain authorized credentials.
- Target unavailable: verify the application is running and reachable from the operator machine.
- No reports generated: confirm `--report`, `--report-formats`, or config `report`/`report_formats` are set.
