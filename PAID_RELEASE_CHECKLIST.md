# Paid Release Checklist

Use this checklist when preparing a paid/private SentinelHunter customer delivery. Private tester onboarding is handled separately in `docs/tester_access.md`.

Use `docs/paid_private_access.md` as the paid/private access policy reference and `docs/license_release_runbook.md` as the final license release runbook.

## 1. Confirm The Release Version

- confirm the intended version in `sentinelhunter/_version.py`
- confirm artifact names and customer instructions match that version
- review `CHANGELOG.md` so the release notes stay honest and current

## 2. Build The Release Artifacts

Before building any distributable artifact, run the release license configuration check:

```bash
python tools/check_release_license_config.py --mode production
python scripts/phase6_release_smoke_check.py --mode production
```

Confirm:

- `SENTINELHUNTER_LICENSE_API_BASE_URL` is a production HTTPS license portal URL
- `SENTINELHUNTER_LICENSE_RESPONSE_SECRET` is present and supplied through the release environment
- `SENTINELHUNTER_LICENSE_KEY` is not set during packaging
- `SENTINELHUNTER_LICENSE_BYPASS` is not set to `local-dev`
- `SENTINELHUNTER_LICENSE_ALLOW_UNSIGNED_LOCAL` is not enabled
- release docs mention HTTPS, license portal setup, bounded offline grace, GUI license UX, and HMAC/asymmetric-signing risk

```bash
python -m build --sdist --wheel
python -m twine check dist/sentinelhunter-*
```

Confirm the expected files are present:

- `dist/sentinelhunter-<version>-py3-none-any.whl`
- `dist/sentinelhunter-<version>.tar.gz`

## 3. Verify A Clean Install

- install from the wheel in a clean environment
- run `sentinelhunter --help`
- run `sentinelhunter scan --help`
- confirm the private license flow still works for activation and scan access
- confirm a scan without valid license configuration blocks before crawler/request work
- confirm the controller guard blocks direct scan-controller bypass in the release smoke suite
- confirm bounded offline grace fails closed for expired, revoked, reset, invalid-signature, and clock-rollback cases
- confirm GUI license errors are displayed clearly and redact raw license keys/secrets

## 4. Prepare The Customer Delivery Package

Include:

- the wheel file for standard delivery
- the source distribution if source delivery is part of the agreement
- `PRIVATE_INSTALL.md`
- a changelog or release-note reference when needed

## 5. Prepare The Customer License

- generate or issue the customer license key through the PHP license portal admin screen
- use a paid/private tier such as `pro`, `private`, `commercial`, or `enterprise`; do not use tester keys for paid customer delivery
- confirm the key is shared separately from package files
- confirm the license activates against the production license portal before delivery
- confirm module access shows the expected paid/private behavior
- share the license key separately from the package files

## 6. Final Delivery Check

- confirm no local secrets or operator files are included
- confirm `.pypirc`, local license files, logs, reports, cache files, raw license keys, response secrets, and admin/API secrets are not in the delivery set
- confirm the install guide still matches the current CLI and license commands
- confirm packaged artifacts do not contain localhost license portal URLs
- confirm packaged artifacts were not built with local-dev bypass or unsigned local response mode

## 7. Deliver Securely

- send artifacts through the agreed private delivery channel
- send the license key through a separate secure channel when possible
- provide the customer with the install guide and the intended release version
