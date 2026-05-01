# SentinelHunter Access Tiers

This document describes how SentinelHunter license tiers map to optional module access. It does not change scan safety, auth-diff validation, Bounty Mode, reporting, delivery bundles, registry behavior, or workspace portability.

## Which Access Path To Use

- Private testers should start with `docs/tester_access.md`.
- Paid/private customers should start with `PRIVATE_INSTALL.md`.
- Operators preparing paid/private delivery should use `PRIVATE_RELEASE.md` and `PAID_RELEASE_CHECKLIST.md`.
- Paid/private access policy and customer key issuance are documented in `docs/paid_private_access.md`.

## Current Policy

| Access state | License status | Module access |
| --- | --- | --- |
| Missing, invalid, or expired | Not valid | Scan blocked until license activation |
| Tester | Valid tester key | Core + selected safe modules |
| Development/Test | Valid development key | Full optional module set |
| Pro | Valid paid pro key | Full optional module set |
| Commercial / Private / Enterprise | Valid paid/private key | Full optional module set |
| Other valid non-paid tier | Valid, not paid | Core + selected safe modules |

## Paid / Private Tiers

The paid/private tiers are `pro`, `private`, `commercial`, and `enterprise`.

Paid/private customer keys should be issued with:

```bash
sentinelhunter license issue-paid --customer "Customer Name" --tier pro --duration 365d
```

Development keys are for internal validation. Tester keys are for controlled private evaluation. Neither should be used as paid customer entitlement.

## Core + Selected Safe Modules

When the optional module layer is enabled, limited access runs the lower-noise module subset:

- CORS checks
- security header checks
- cookie flag checks
- HSTS checks
- HTTPS enforcement checks
- CSP analysis

Tester keys use this mode so private testers can evaluate SentinelHunter meaningfully without unlocking the full paid module surface.

## Full Optional Module Set

Development and paid tiers retain the full optional module set, including the limited-access modules plus:

- IDOR module family
- HTTP method checks
- directory listing checks
- sensitive file checks
- open redirect checks
- privilege engine checks

This keeps pro, private, commercial, enterprise, and development validation behavior distinct from tester access.

## Operator Visibility

`sentinelhunter license status` shows the current license mode and module access label. Scan startup also logs a concise access summary after a valid license is confirmed.

Reports, delivery bundles, and run registry entries include sanitized execution context fields for traceability:

- `license_mode`
- `license_tier`
- `license_state`
- masked `license_id`
- `expires_at`
- `module_access`

Raw license keys are not written to reports, bundles, registry records, or workspace artifacts.

## Safety Notes

- The core scan pipeline remains license-gated before execution.
- Portal-backed license checks run after scan options are resolved and immediately before the core scan pipeline starts.
- `ScanController.run()` requires the process-local verified license marker, blocking direct internal bypass before request engines, crawler work, or scanning stages start.
- If the license API is temporarily unavailable, a short bounded offline grace may allow scanning only from a previously signed, active, non-expired cached portal response. The default grace window is 72 hours and cannot exceed 168 hours.
- Offline grace fails closed for missing or invalid cache signatures, revoked/inactive/expired licenses, reset/deactivated devices, expired grace windows, and clock rollback.
- Tester access does not bypass real-target-safe mode, auth-diff validation, Bounty Mode guardrails, report hardening, delivery bundle safety, registry behavior, or workspace portability.
- Missing, invalid, and expired licenses remain blocked before scan execution.
- Legacy offline license issue commands remain local/testing tools only. Production license keys should be created in the SentinelHunter license portal.
- Production packages must pass the release license configuration check before distribution so they do not ship with localhost API URLs, embedded customer keys, local-dev bypass, unsigned local mode, or placeholder response secrets.
- Final paid/private release review should also run `scripts/phase6_release_smoke_check.py --mode production` and follow `docs/license_release_runbook.md`.
