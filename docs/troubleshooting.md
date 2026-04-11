# SentinelHunter Troubleshooting

Use this guide when an operator cannot complete setup, scanning, report generation, or session packaging.

## License Fails

Check status:

```powershell
python -m core.scanner license status
```

If invalid, activate the provided key:

```powershell
python -m core.scanner license activate <LICENSE_KEY>
```

## Config Does Not Load

Validate that the file exists and is JSON:

```powershell
python -m core.scanner scan --config configs/demo_localhost_scan.json
```

Common causes:

- file path typo
- invalid JSON
- config missing `target` or `url`
- unsupported mode value
- placeholder target not replaced

## Reports Are Missing

Confirm the config or command requests report output:

```json
"report": true,
"report_formats": ["json", "html"]
```

Or use CLI flags:

```powershell
python -m core.scanner scan -u https://target.example -m balanced --report-formats json,html
```

## Auth Context Sanity Fails

Check:

- User A and User B credentials are valid.
- User A and User B are distinct accounts.
- Tokens are not expired.
- Cookie domains match the target host.
- The target accepts the provided auth mechanism.

Do not trust BOLA/IDOR output from a run where auth context sanity is invalid.

## Bundle Creation Fails

Confirm the JSON report path exists:

```powershell
python tools\package_scan_session.py --report-json reports\report_<scan_id>.json --out-dir bundles
```

Common causes:

- wrong report path
- scan generated only HTML
- report output directory changed
- filesystem permission issue

## Demo Output Looks Noisy

Use normal log mode. Avoid `--verbose` during client demos unless actively debugging.

Signals worth watching:

- `[DIFF]`
- `[AUTH_DIFF] Auth context sanity checked`
- `[AUTH_DIFF] Replay target selection`
- `[AUTH_DIFF] Final replay completed`
- `[Results] Findings by severity`
- `[Report] JSON saved`
- `[Report] HTML saved`
