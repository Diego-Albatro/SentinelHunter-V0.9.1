# Private Install Guide

This guide is for paid/private customer delivery. Private testers should use `docs/tester_access.md` instead.

For paid/private access policy and key issuance guidance, see `docs/paid_private_access.md`.
For the maintainer release process, see `docs/license_release_runbook.md`.

This package is delivered privately and is not installed from a public package index.

Before you start:

- Open a terminal in the folder that contains the release file you received.
- Use the wheel install if you received a `.whl` file. Use the source install only if you received a `.tar.gz` file.
- Use one install command only.

## 1. Install SentinelHunter

If you received the wheel file:

```bash
python -m pip install sentinelhunter-0.9.1-py3-none-any.whl
```

If you received the source distribution:

```bash
python -m pip install sentinelhunter-0.9.1.tar.gz
```

Checkpoint:

- the install completes without errors
- `sentinelhunter --help` works

## 2. Activate Your License

Configure the license portal settings provided with your private delivery:

```powershell
$env:SENTINELHUNTER_LICENSE_API_BASE_URL = "https://licenses.example.com"
$env:SENTINELHUNTER_LICENSE_RESPONSE_SECRET = "<provided-response-secret>"
$env:SENTINELHUNTER_LICENSE_KEY = "<your-license-key>"
```

If your delivery uses the existing local key storage mechanism instead of an environment variable, follow the operator-provided storage instructions. Do not paste license keys into screenshots, support tickets, scan configs, reports, or shared logs.

Checkpoint:

- the license key is configured without being committed or embedded into package files
- the license API URL is the production HTTPS portal URL
- paid/private customer licenses should show the agreed tier, such as `PRO`, `PRIVATE`, `COMMERCIAL`, or `ENTERPRISE`

## 3. Confirm License Status

Check license status:

```bash
sentinelhunter license status
```

Checkpoint:

- the status shows `VALID`
- the output shows your license details such as tier and license ID
- module access matches the paid/private tier policy
- the output does not print your full license key

## 4. Verify The CLI

```bash
sentinelhunter --help
sentinelhunter scan --help
```

## 5. Run Your First Scan

```bash
sentinelhunter scan -u https://example.com -m balanced
```

Checkpoint:

- the scan starts normally instead of showing a license-required message

If a valid license is not present, SentinelHunter will stop before scan execution and show a clear license-required message.

If your environment does not allow dependency downloads during install, request a dependency-approved internal mirror or an offline dependency bundle from the maintainer.

Do not enable local development settings such as `SENTINELHUNTER_LICENSE_BYPASS=local-dev` or `SENTINELHUNTER_LICENSE_ALLOW_UNSIGNED_LOCAL=1` for customer use. Do not share raw license keys, response secrets, activation cache files, raw hardware IDs, or screenshots/logs containing those values.

If a device limit or reset issue occurs, contact support for an admin-side device reset from the license portal.
