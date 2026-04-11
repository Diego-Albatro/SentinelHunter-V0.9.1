# SentinelHunter CLI Contract

This contract defines the stable operator-facing command surface for Phase 4 packaging. It documents the commands another operator can rely on without knowing internal scanner details.

## Primary Command

```powershell
python -m core.scanner scan -u https://target.example -m balanced --report-formats json,html
```

Equivalent installed entry point:

```powershell
sentinelhunter scan -u https://target.example -m balanced --report-formats json,html
```

Use `python -m core.scanner` inside the repository when validating a checkout. Use `sentinelhunter` after installing the package in an operator environment.

## Stable Scan Flags

- `-u`, `--url`: Target URL. Must start with `http://` or `https://`.
- `-m`, `--mode`: Scan mode. Supported values are `quick`, `balanced`, and `deep`.
- `--config`: Load scan settings from a JSON config file. Explicit CLI flags override config values where practical.
- `--crawl`: Explicitly enable same-origin crawl discovery. This is the default behavior.
- `--no-crawl`: Scan only the exact target URL.
- `--max-urls`: Override the mode URL cap for this run.
- `--features`: Select feature groups, such as `core`, `default`, or `core,misconfig`.
- `--enable-modules`: Compatibility alias for enabling the optional module layer.
- `--report`: Generate both JSON and HTML reports.
- `--report-formats`: Report formats. Supported values are `json`, `html`, `json,html`, `html,json`, or `both`.
- `--out-dir`: Output directory for generated reports. Default is `reports`.
- `--auth-header`: Add an auth header to all scan requests, for example `Authorization: Bearer <TOKEN>`.
- `--auth-cookie`: Add auth cookies to all scan requests, for example `session=<VALUE>`.
- `--auth-label`: Label the single authenticated context in output.
- `--print-findings`: Print terminal finding summaries.
- `--verbose`: Show detailed detector diagnostics.

## Mode Contract

- `quick`: fastest first-pass scan; scans up to 10 URLs by default; auth-diff replay limit is 5.
- `balanced`: recommended general-purpose and demo mode; scans up to 20 URLs by default; auth-diff replay limit is 10.
- `deep`: broader and slower scan; scans up to 35 URLs by default; auth-diff replay limit is 20.

## Recommended Operator Commands

Balanced report run:

```powershell
python -m core.scanner scan -u https://target.example -m balanced --report-formats json,html --out-dir reports
```

Config-driven run:

```powershell
python -m core.scanner scan --config configs/example_scan.json
```

No-crawl smoke test:

```powershell
python -m core.scanner scan -u http://localhost:3000 -m quick --no-crawl --max-urls 1 --report-formats json,html --out-dir reports/config_demo
```

Multi-context baseline validation:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

## Output Contract

- JSON reports are written as `report_<scan_id>.json`.
- HTML reports are written as `report_<scan_id>.html`.
- Reports are written to `--out-dir`, defaulting to `reports`.
- Auth/BOLA/IDOR report examples must use placeholders such as `<USER_A_TOKEN>` and `<USER_B_TOKEN>`, never real tokens.

## Compatibility Notes

- The interactive launcher remains available when no arguments are supplied.
- The `scan` command remains the supported non-interactive product workflow.
- The Phase 4 config layer maps to existing scan settings and does not change detection behavior.
