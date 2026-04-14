# SentinelHunter Tester Access

This guide is for private testers evaluating SentinelHunter with a tester key. It is separate from paid/private customer delivery.

Use the paid/private install path only if you are receiving SentinelHunter as a commercial customer or private paid engagement.

## What Tester Access Means

Tester access is a valid offline license mode for controlled private evaluation.

Tester mode:

- activates with a normal SentinelHunter offline key
- shows `Mode: Tester` in `sentinelhunter license status`
- allows normal licensed scan execution
- keeps optional module access intentionally limited to core + selected safe modules
- does not bypass real-target-safe mode, Bounty Mode guardrails, auth-diff validation, report safety, delivery bundle safety, registry behavior, or workspace portability

## Install

Install the private artifact you were given by the maintainer.

If you received a wheel:

```bash
python -m pip install sentinelhunter-0.9.1-py3-none-any.whl
```

If you received a source distribution:

```bash
python -m pip install sentinelhunter-0.9.1.tar.gz
```

Confirm the CLI is available:

```bash
sentinelhunter --help
```

## Activate Your Tester Key

Activate the tester key provided to you:

```bash
sentinelhunter license activate "<tester-license-key>"
```

Do not commit, paste publicly, or include the key in reports, logs, bundles, screenshots, or workspace exports.

## Confirm Tester Status

Check the local license state:

```bash
sentinelhunter license status
```

Expected result:

- `Status: VALID`
- `Mode: Tester`
- `Tier: TESTER`
- `Module access: Core + selected safe modules`

If the status is missing, invalid, or expired, request a fresh tester key from the maintainer.

## Evaluation Expectations

Use SentinelHunter only against systems you are authorized to test.

Good tester feedback includes:

- install or activation issues
- confusing CLI output
- report clarity issues
- false positives or findings that are hard to reproduce
- Bounty Mode or real-target-safe workflow friction
- platform or terminal compatibility issues

Do not use tester access as proof of paid entitlement. Tester keys are intended for controlled evaluation and may be time-limited.

## Paid / Private Customer Path

Paid or private customer delivery uses the separate private install and release documentation:

- `PRIVATE_INSTALL.md`
- `PRIVATE_RELEASE.md`
- `PAID_RELEASE_CHECKLIST.md`
