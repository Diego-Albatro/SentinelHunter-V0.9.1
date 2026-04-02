# Paid Release Checklist

Use this checklist when preparing a paid SentinelHunter delivery.

## 1. Confirm The Release Version

- confirm the intended version in `sentinelhunter/_version.py`
- confirm artifact names and customer instructions match that version
- review `CHANGELOG.md` so the release notes stay honest and current

## 2. Build The Release Artifacts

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

## 4. Prepare The Customer Delivery Package

Include:

- the wheel file for standard delivery
- the source distribution if source delivery is part of the agreement
- `PRIVATE_INSTALL.md`
- a changelog or release-note reference when needed

## 5. Prepare The Customer License

- generate or issue the customer license key through the approved internal process
- verify the license activates successfully before delivery
- share the license key separately from the package files

## 6. Final Delivery Check

- confirm no local secrets or operator files are included
- confirm `.pypirc`, local license files, logs, reports, and cache files are not in the delivery set
- confirm the install guide still matches the current CLI and license commands

## 7. Deliver Securely

- send artifacts through the agreed private delivery channel
- send the license key through a separate secure channel when possible
- provide the customer with the install guide and the intended release version
