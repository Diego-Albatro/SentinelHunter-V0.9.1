# SentinelHunter Configuration

SentinelHunter supports repeatable scan settings through a JSON config file passed to `scan --config`.

```powershell
python -m core.scanner scan --config configs/example_scan.json
```

Explicit CLI values override config values where practical. For example, an operator can use the same config but change the output folder:

```powershell
python -m core.scanner scan --config configs/example_scan.json --out-dir reports/client_a
```

## Config Schema

The config root may be either the scan object directly or an object with a `scan` key.

```json
{
  "scan": {
    "target": "https://api.example.test",
    "product_profile": "operator-review",
    "preset": "auth-validation",
    "mode": "balanced",
    "crawl": true,
    "real_target_safe": false,
    "max_urls": 20,
    "features": ["default"],
    "report": true,
    "report_formats": ["json", "html"],
    "out_dir": "reports",
    "delivery_bundle": true,
    "bundle_dir": "delivery_bundles",
    "registry_path": ".sentinelhunter/run_registry.json",
    "profiles_file": "configs/product_profiles.json",
    "engagement_manifest": "configs/engagement_manifest.example.json",
    "review_state": "internal_review",
    "pricing_tier": "starter",
    "service_tags": ["api-security", "bola"],
    "export_zip": false,
    "print_findings": false,
    "verbose": false,
    "auth_context_files": {
      "user_a": "auth_context_user_a.example.json",
      "user_b": "auth_context_user_b.example.json"
    }
  }
}
```

## Supported Fields

- `target` or `url`: Target URL.
- `product_profile`: Named product profile from `configs/product_profiles.json`.
- `profiles_file`: Optional alternate product profiles file.
- `preset` or `engagement_preset`: Repeatable workflow preset. Supported values are `auth-validation`, `client-delivery`, `local-lab`, and `api-endpoint-review`.
- `mode`: `quick`, `balanced`, or `deep`.
- `crawl`: `true` to use same-origin crawl discovery.
- `no_crawl`: `true` to scan only the exact target.
- `real_target_safe`: `true` to require a narrow endpoint target and force quick, no-crawl, single-URL, conservative execution.
- `max_urls`: Optional URL cap override.
- `features`: Feature group string or list.
- `enable_modules`: Enables the optional module layer.
- `report`: `true` to generate reports.
- `report_formats`: `json`, `html`, `both`, or a list such as `["json", "html"]`.
- `out_dir`: Report output directory.
- `delivery_bundle`: `true` to create a sanitized service-delivery bundle after report generation.
- `bundle_dir`: Delivery bundle output directory.
- `registry_path`: Product run registry path. Defaults to `.sentinelhunter/run_registry.json`.
- `engagement_manifest`: JSON manifest with service engagement metadata.
- `review_state`: `internal_review`, `approved_for_client`, or `on_hold`.
- `pricing_tier`: Optional package/tier label for service metadata.
- `service_tags`: String or list of internal service tags.
- `export_zip`: `true` to export the delivery bundle as a zip archive.
- `print_findings`: Print terminal findings.
- `verbose`: Show detailed detector diagnostics.
- `auth_headers`: Dict or list of headers for a single authenticated context.
- `auth_cookies`: Dict or list of cookies for a single authenticated context.
- `auth_label`: Label for a single authenticated context.
- `auth_context_files`: User A/User B auth profile files for multi-context auth-diff scans.
- `auth_contexts`: Inline User A/User B auth profiles.
- `bounty_mode`: Enable low-noise bounty/VDP execution.
- `bounty_header`: Optional program-required researcher identification header.
- `bounty_scope`: Allowed host/root scope rules for Bounty Mode.
- `bounty_max_rps`: Bounty Mode request-rate ceiling, capped at 3 rps.

## Auth Context Files

Auth context files are JSON objects. Example:

```json
{
  "authorization": "Bearer <USER_A_TOKEN>",
  "cookies": {
    "session": "<USER_A_SESSION_COOKIE>"
  }
}
```

Supported auth profile fields:

- `authorization`: Full Authorization header value.
- `token`: Token value that will be converted to `Bearer <token>`.
- `headers`: Additional headers.
- `cookies`: Cookie mapping or browser-style cookie list.
- `cookie`: Raw cookie header string.

Do not commit real client tokens or session cookies. Keep real auth files outside version control or use temporary operator-only paths.

## Included Example Configs

- `configs/example_scan.json`: Template for a balanced authenticated API scan.
- `configs/demo_localhost_scan.json`: Runnable local smoke-test config for `http://localhost:3000` with no secrets.
- `configs/client_delivery_endpoint.json`: Endpoint-safe client delivery preset example.
- `configs/bounty_mode.example.json`: Low-noise bug bounty / VDP endpoint validation example.
- `configs/engagement_manifest.example.json`: Service engagement metadata example.
- `configs/product_profiles.json`: Product-level operator workflow profiles.
- `configs/auth_context_user_a.example.json`: Placeholder User A auth profile.
- `configs/auth_context_user_b.example.json`: Placeholder User B auth profile.

## Engagement Presets

- `client-delivery`: Forces real-target-safe endpoint execution, quick mode, no crawl, one URL, JSON/HTML reports, and delivery bundle output.
- `api-endpoint-review`: Same safe endpoint restrictions with focused `core,misconfig` coverage.
- `auth-validation`: Balanced multi-context auth validation with JSON/HTML reports and delivery bundle output.
- `local-lab`: Quick no-crawl local smoke workflow with bundle output disabled by default.
- `bounty-safe`: Low-noise bug bounty / VDP endpoint validation with real-target-safe guardrails, no crawl, one URL, and JSON/HTML plus delivery bundle output.

## Product Profiles

Product profiles layer stable output roots and service defaults on top of existing presets:

- `client-handoff`: endpoint-safe client delivery defaults with zip export and registry recording.
- `operator-review`: balanced auth-validation defaults for internal review.
- `local-product-smoke`: local quick workflow for product smoke validation.

Run a profile with:

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --product-profile client-handoff
```

## Validation Command

Use this command to verify config loading without real auth material:

```powershell
python -m core.scanner scan --config configs/demo_localhost_scan.json
```

Expected result:

- Config load log appears.
- Scan completes.
- JSON and HTML reports are generated under `reports/config_demo`.

## License Portal Configuration

Phase 6 scanner licensing uses the SentinelHunter license portal before scan execution starts. The CLI checks the license after scan options are resolved and immediately before the core scan pipeline is called. `ScanController.run()` also requires the process-local verified license marker so direct internal controller calls are blocked unless they pass through the gate first.

Configure these environment variables for portal-backed licensing:

- `SENTINELHUNTER_LICENSE_KEY`: Customer license key. Do not print it, commit it, or place it in scan configs.
- `SENTINELHUNTER_LICENSE_API_BASE_URL`: License portal base URL, for example `https://licenses.example.com`.
- `SENTINELHUNTER_LICENSE_RESPONSE_SECRET`: Interim HMAC response verification secret. Do not commit it.

Production packaging requires:

- `SENTINELHUNTER_LICENSE_API_BASE_URL` to be a production HTTPS URL, not localhost or a private test address.
- `SENTINELHUNTER_LICENSE_RESPONSE_SECRET` to be supplied through the release environment, not hardcoded in source, specs, or build scripts.
- `SENTINELHUNTER_LICENSE_KEY` to be unset during packaging so customer keys are never embedded in artifacts.
- `SENTINELHUNTER_LICENSE_BYPASS` to be unset.
- `SENTINELHUNTER_LICENSE_ALLOW_UNSIGNED_LOCAL` to be unset.

Run the release preflight before production packaging:

```powershell
python tools\check_release_license_config.py --mode production
python scripts\phase6_release_smoke_check.py --mode production
```

Use `docs/license_release_runbook.md` for the final production release checklist.

Local development only:

- `SENTINELHUNTER_ENV=local` or `SENTINELHUNTER_ENV=test`
- `SENTINELHUNTER_LICENSE_BYPASS=local-dev` allows the pre-scan gate to pass without contacting the portal.
- `SENTINELHUNTER_LICENSE_ALLOW_UNSIGNED_LOCAL=1` allows unsigned local API responses only in local/dev/test environments.
- If no API base URL is configured in local/dev/test, the scanner defaults to `http://127.0.0.1:8000`.
- Local package experiments must opt in with `tools\check_release_license_config.py --mode local` or the build wrapper `-LocalDevBuild` flag. Never use local mode for customer artifacts.
- `SENTINELHUNTER_LICENSE_OFFLINE_GRACE_HOURS` optionally adjusts temporary offline grace after a signed online verification. The default is 72 hours and values are clamped to 0 through 168 hours.

The legacy `sentinelhunter license issue-*` commands are for local/testing workflows only. Portal-created production keys should come from the PHP license portal admin screen.

Desktop GUI behavior:

- The GUI calls the existing CLI backend and displays license-gate results from CLI output.
- Missing, invalid, expired, revoked, inactive, device-limit, device-reset, API-unavailable, and invalid-signature states are shown as license-specific messages.
- The GUI redacts license keys and response secrets from command previews and runtime logs.
- GUI controls are not the enforcement boundary. Enforcement remains in `core/scanner.py` before `run_scan(...)` and in `ScanController.run()` before network/crawler/stage work.

Security notes:

- Raw license keys are not written to reports, bundles, registry records, or the sanitized license cache.
- Raw hardware IDs are not stored. The scanner derives a client-side device fingerprint and the portal hashes it again before database storage.
- Offline grace is bounded and only applies when the license API is temporarily unavailable, a previous signed online response exists in the sanitized cache, the cached license and device are active, the response signature verifies, the license is not expired, and local clock rollback is not detected.
- Explicit server denial such as revoked, inactive, expired, device reset, device not activated, device limit reached, or invalid license does not use offline grace.
- The HMAC response secret is an interim client-verification mechanism and can be extracted from distributed binaries. A future asymmetric response-signing design would reduce that risk.
