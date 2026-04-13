# Private Install Guide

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

- the output shows `License activated successfully.`
- private testers may receive a tester key; this should activate normally and show `Mode: Tester`

## 3. Confirm License Status

Check license status:

```bash
sentinelhunter license status
```

Checkpoint:

- the status shows `valid`
- the output shows your license details such as tier and license ID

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
