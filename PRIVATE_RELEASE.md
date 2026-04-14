# Private Release Guide

This guide documents the paid/private customer delivery path for SentinelHunter. It does not describe tester onboarding or public package publication.

Private tester onboarding is documented separately in `docs/tester_access.md`.

Paid/private access policy and customer key issuance are documented in `docs/paid_private_access.md`.

## Build Release Artifacts

```bash
python -m pip install --upgrade build
python -m build --sdist --wheel
```

Expected artifacts for the current release line:

- `dist/sentinelhunter-0.9.1-py3-none-any.whl`
- `dist/sentinelhunter-0.9.1.tar.gz`

## Verify Artifacts

```bash
python -m pip install --upgrade twine
python -m twine check dist/sentinelhunter-*
```

## Prepare the Private Delivery Bundle

Deliver at least:

- `dist/sentinelhunter-0.9.1-py3-none-any.whl`
- `PRIVATE_INSTALL.md`
- `docs/paid_private_access.md` when the recipient needs access-policy context
- the customer's paid/private license key, shared separately from the package files

Optional bundle for operator-friendly delivery:

```powershell
Compress-Archive `
  -Path dist\sentinelhunter-0.9.1-py3-none-any.whl,PRIVATE_INSTALL.md `
  -DestinationPath dist\sentinelhunter-0.9.1-private-release.zip `
  -Force
```

Include `dist/sentinelhunter-0.9.1.tar.gz` as well if source delivery is part of the agreement.

## Release Checks

Before sending a private release:

- confirm `sentinelhunter --help` works from a clean install
- confirm `sentinelhunter license status` works
- confirm `sentinelhunter license issue-paid --help` documents the paid/private tiers
- confirm a valid license allows `sentinelhunter scan ...` to run
- do not include `.pypirc`, local license files, logs, reports, or other operator-local state

## Delivery Notes

- The wheel is the preferred customer artifact for standard private installs.
- The source distribution is useful when source delivery is required.
- The license system remains the runtime gate; package delivery alone should not be treated as license activation.
- Tester keys are handled through the separate tester access path and should not be mixed into paid customer release packages.
