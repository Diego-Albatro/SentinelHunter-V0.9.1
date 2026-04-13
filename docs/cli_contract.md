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
- `--engagement-preset`, `--preset`: Apply a repeatable service workflow preset. Supported values are `auth-validation`, `client-delivery`, `local-lab`, and `api-endpoint-review`.
- `--product-profile`: Apply a named product profile from `configs/product_profiles.json`.
- `--profiles-file`: Override the product profiles file.
- `--crawl`: Explicitly enable same-origin crawl discovery. This is the default behavior.
- `--no-crawl`: Scan only the exact target URL.
- `--max-urls`: Override the mode URL cap for this run.
- `--real-target-safe`: Controlled endpoint-only execution for authorized real targets. Blocks root or bare-domain targets, forces quick mode, disables crawl, limits the run to one URL, and uses conservative pacing.
- `--features`: Select feature groups, such as `core`, `default`, or `core,misconfig`.
- `--enable-modules`: Compatibility alias for enabling the optional module layer.
- `--report`: Generate both JSON and HTML reports.
- `--report-formats`: Report formats. Supported values are `json`, `html`, `json,html`, `html,json`, or `both`.
- `--out-dir`: Output directory for generated reports. Default is `reports`.
- `--delivery-bundle`: Create a sanitized service-delivery bundle after reports are generated.
- `--bundle-dir`: Output directory for delivery bundles. Default is `delivery_bundles`.
- `--registry-path`: Machine-readable run registry updated after delivery bundle generation. Default is `.sentinelhunter/run_registry.json`.
- `--engagement-manifest`: Load service engagement metadata from a JSON manifest.
- `--review-state`: Handoff review state. Supported values are `internal_review`, `approved_for_client`, and `on_hold`.
- `--pricing-tier`: Optional service package or pricing label stored in bundle metadata.
- `--service-tags`: Comma-separated internal service classification tags stored in bundle metadata.
- `--export-zip`: Export the generated delivery bundle as a zip archive with checksum metadata.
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

Controlled real-target endpoint run:

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --real-target-safe --report-formats json,html --out-dir reports
```

Preset-driven client delivery run:

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --preset client-delivery
```

Config-driven client delivery run:

```powershell
python -m core.scanner scan --config configs/client_delivery_endpoint.json
```

Manifest-driven service run:

```powershell
python -m core.scanner scan --engagement-manifest configs/engagement_manifest.example.json --review-state internal_review --delivery-bundle
```

Inspect a delivery bundle:

```powershell
python -m core.scanner bundle inspect delivery_bundles/example_client/sentinelhunter_<scan_id>
```

Product profile run:

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --product-profile client-handoff
```

List saved product runs:

```powershell
python -m core.scanner runs list --review-state internal_review
```

Show one saved run:

```powershell
python -m core.scanner runs detail <run_id>
```

Export, import, and index registry metadata:

```powershell
python -m core.scanner runs export .sentinelhunter/run_registry_export.json
python -m core.scanner runs import .sentinelhunter/run_registry_export.json
python -m core.scanner runs dashboard
```

Portable workspace export/import:

```powershell
python -m core.scanner workspace export .sentinelhunter/workspace_export.zip --run-id <run_id>
python -m core.scanner workspace inspect .sentinelhunter/workspace_export.zip
python -m core.scanner workspace import .sentinelhunter/workspace_export.zip --destination-dir imported_workspaces --registry-path .sentinelhunter/imported_registry.json
```

Multi-context baseline validation:

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

## Output Contract

- JSON reports are written as `report_<scan_id>.json`.
- HTML reports are written as `report_<scan_id>.html`.
- Reports are written to `--out-dir`, defaulting to `reports`.
- Delivery bundles are written under `--bundle-dir` as `sentinelhunter_<scan_id>/`.
- Bundle-capable runs include `reports/`, `evidence/`, `summaries/`, `run_metadata/`, and `README.md`.
- Phase 9 handoff bundles also include `handoff/`, audience summaries, runbook/checklist files, checksum metadata, and optional zip archives.
- Product-style delivery bundle runs are indexed in `.sentinelhunter/run_registry.json`.
- Portable workspaces package selected registry records plus delivery bundles into one transferable zip archive.
- Auth/BOLA/IDOR report examples must use placeholders such as `<USER_A_TOKEN>` and `<USER_B_TOKEN>`, never real tokens.

## Compatibility Notes

- The interactive launcher remains available when no arguments are supplied.
- The `scan` command remains the supported non-interactive product workflow.
- The Phase 4 config layer maps to existing scan settings and does not change detection behavior.
- Use `--real-target-safe` for narrow, authorized real-target endpoint validation where broad crawling would be too noisy.
