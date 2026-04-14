# Private Install Guide

This guide is for paid/private customer delivery. Private testers should use `docs/tester_access.md` instead.

For paid/private access policy and key issuance guidance, see `docs/paid_private_access.md`.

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

Activate the provided license key:

```bash
sentinelhunter license activate "<your-license-key>"
```

Checkpoint:

- the output shows the license is valid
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
