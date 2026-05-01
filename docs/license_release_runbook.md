# SentinelHunter License Release Runbook

Use this runbook before paid/private distribution. It covers the PHP license portal, scanner release guardrails, customer handoff, and safe smoke validation. Do not use it to run real external scans.

## 1. Website / License Portal Readiness

- Confirm the portal runs on PHP 8.2 or newer.
- Confirm HTTPS is enabled before production license use.
- Confirm HSTS is enabled only after HTTPS is verified.
- Confirm `.env` exists on the server and contains production secrets for `LICENSE_HASH_SECRET`, `LICENSE_RESPONSE_SECRET`, and `DEVICE_HASH_SECRET`.
- Confirm no `.env`, admin secret, database dump, or raw license key is committed or exposed through the web root.
- Confirm admin license creation works from the PHP portal admin screen.
- Confirm the license API activate, verify, and deactivate endpoints work over HTTPS.
- Confirm admin device reset/deactivate works and stores only hashed device fingerprints.

## 2. Scanner Release Readiness

- Confirm the CLI license gate runs before `run_scan(...)`.
- Confirm `ScanController.run()` blocks direct execution without the verified process-local license marker.
- Confirm `tools/check_release_license_config.py --mode production` passes with production environment values.
- Confirm `scripts/phase6_release_smoke_check.py --mode production` passes before packaging.
- Confirm bounded offline grace behavior is understood: it applies only to temporary API unavailability with a valid signed cache.
- Confirm GUI license UX shows license errors clearly while still relying on CLI/core/controller enforcement.

## 3. Production Environment Variables

- `SENTINELHUNTER_LICENSE_API_BASE_URL`: production HTTPS license portal URL.
- `SENTINELHUNTER_LICENSE_RESPONSE_SECRET`: interim HMAC response verification secret supplied securely at runtime/release time.
- `SENTINELHUNTER_LICENSE_KEY`: customer license key for customer runtime use only, not packaging.
- `SENTINELHUNTER_LICENSE_OFFLINE_GRACE_HOURS`: optional bounded offline grace override, clamped to 0 through 168 hours.

Do not place response secrets, API secrets, or customer license keys in screenshots, support logs, reports, cache examples, or public docs.

## 4. Must-Not-Ship Checks

- No localhost, `127.0.0.1`, `0.0.0.0`, private test, or plain HTTP license API URL in production artifacts.
- No `SENTINELHUNTER_LICENSE_BYPASS=local-dev` in production builds.
- No `SENTINELHUNTER_LICENSE_ALLOW_UNSIGNED_LOCAL=1` unsigned local mode in production builds.
- No embedded license key.
- No response secret in docs, logs, screenshots, release notes, or artifacts.
- No test license in artifacts.
- No raw hardware ID, raw device fingerprint, or raw platform identifier in logs/cache/artifacts.

## 5. Release Smoke Tests

- No license blocks scan before crawler/request/stage work.
- Invalid license blocks scan safely.
- Valid license allows only a safe mocked scan path during release validation.
- Controller guard blocks direct bypass before network/crawler/stage work.
- GUI shows license errors clearly and redacts keys/secrets.
- Offline grace works only when the API is unavailable and a valid signed cache exists.
- Expired, revoked, inactive, reset, deactivated, invalid-signature, or device-limit states fail closed.

Run:

```powershell
python tools\check_release_license_config.py --mode production
python scripts\phase6_release_smoke_check.py --mode production
```

## 6. Customer Handoff

- Create production portal keys in the PHP license portal admin screen.
- Send the package and the customer license key through separate secure channels when possible.
- Tell customers how to set `SENTINELHUNTER_LICENSE_KEY`, `SENTINELHUNTER_LICENSE_API_BASE_URL`, and the provided response secret.
- Tell customers not to share raw license keys, screenshots containing keys/secrets, raw device fingerprints, or activation cache files publicly.
- Direct customers to support for device reset or deactivation issues.

## 7. Known Release Risks

- The current response verification uses a shared HMAC secret; this is extractable from distributed clients.
- Future asymmetric response signing should replace the shared response secret.
- PyInstaller artifacts can be patched by a determined attacker.
- Code signing, artifact hashing, and production deployment verification remain required before broad distribution.
