# Reproducible Scan Session Packaging

A reproducible SentinelHunter session package captures what was run, what was produced, and enough metadata for another operator to understand the result later.

## Recommended Flow

1. Prepare or copy a scan config.
2. Run the scan.
3. Confirm JSON and HTML reports were generated.
4. Package the session bundle.
5. Review the bundle for secrets before external delivery.

## Commands

Run from config:

```powershell
python -m core.scanner scan --config configs/example_scan.json
```

Package the generated report:

```powershell
python tools\package_scan_session.py --report-json reports\report_<scan_id>.json --out-dir bundles --config configs/example_scan.json --zip
```

## What Makes A Session Reproducible

The bundle records:

- scan ID
- target
- mode
- generated report timestamp
- finding summary
- extracted findings
- generated JSON and HTML reports
- redacted effective config, when supplied
- hashes for packaged files

This does not guarantee the target will behave the same later. It gives another operator enough context to understand how the result was produced and what settings were used.

## What Not To Package

Do not include:

- real bearer tokens
- real session cookies
- client credentials
- local browser profiles
- screenshots containing sensitive data unless explicitly approved
- unrelated logs with secrets

Use placeholders in examples and keep real auth material in operator-only storage.

## Review Checklist

- `manifest.json` exists.
- `reports/report_<scan_id>.json` exists.
- `reports/report_<scan_id>.html` exists.
- `findings/findings.json` exists.
- `metadata/scan_metadata.json` exists.
- `metadata/effective_config.redacted.json` exists if a config was supplied.
- The bundle has no real tokens or session cookies.
- The report opens locally.
- The finding count in the manifest matches the report summary.
