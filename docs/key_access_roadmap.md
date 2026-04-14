# Key & Access Roadmap

## Purpose

The Key & Access Roadmap defines how SentinelHunter should evolve from its current strict offline license gate into a cleaner access model for private testers, early paid users, and later pro or enterprise tiers.

This roadmap is separate from the completed engineering roadmap. It does not change scanning, auth-diff validation, Bounty Mode, reporting, delivery bundles, run registry behavior, or workspace portability. It focuses only on access control, license/key UX, tester onboarding, and future commercial readiness.

## Current System Snapshot

SentinelHunter already has an active offline access foundation:

- `core/license_manager.py` provides local license validation, activation, status checks, development key issuing, paid-tier recognition, and local runtime state tracking.
- `core/scanner.py` exposes `sentinelhunter license status`, `sentinelhunter license activate`, `sentinelhunter license issue-dev`, `sentinelhunter license issue-tester`, and `sentinelhunter license issue-paid`.
- `core/scanner.py` blocks scan execution when no valid license is configured.
- `core/module_runner.py` contains free/pro style module gating behavior through `LicenseManager().is_paid()`.
- `PRIVATE_INSTALL.md`, `PRIVATE_RELEASE.md`, `PAID_RELEASE_CHECKLIST.md`, and `SALES.md` already describe private paid distribution and license activation.

Current constraint:

- The license system works, tester keys are now a first-class offline access path, and tester onboarding is documented separately from paid customer delivery.

## Target State

SentinelHunter should support a practical access model with:

- a stable, understandable license/key UX
- an explicit tester key or tester mode for private validation users
- a simple key issuance workflow for the operator
- clear tier/access policy for free, tester, pro, commercial, and enterprise usage
- separate tester onboarding docs and paid customer install docs
- runtime visibility that explains current access state without exposing secrets
- a future-ready commercial path without requiring a SaaS licensing backend

## Stage 1 — License UX Stabilization

Status: Implemented

Objective:

- Make the current offline license flow easier to understand and safer to support.

Files likely involved:

- `core/license_manager.py`
- `core/scanner.py`
- `PRIVATE_INSTALL.md`
- `PAID_RELEASE_CHECKLIST.md`

Intended outcome:

- `license status` clearly explains whether access is valid, missing, expired, or invalid.
- Scan-blocking messages tell the operator exactly what to do next.
- Activation guidance is consistent across CLI output and docs.

Constraints and risks:

- Do not remove the offline license gate.
- Do not expose raw license keys in logs, reports, bundles, or workspace exports.
- Preserve existing `license activate`, `license status`, and `license issue-dev` commands.

## Stage 2 — Explicit Tester Mode / Tester Keys

Status: Implemented

Objective:

- Add a clean private tester path that does not feel like a paid customer flow.

Files likely involved:

- `core/license_manager.py`
- `core/scanner.py`
- `docs/tester_access.md`
- `PRIVATE_INSTALL.md`

Intended outcome:

- Tester keys are recognized as a distinct access type.
- Testers can activate and verify access with clear instructions.
- Tester access can be time-limited and labeled without pretending the user is a paid customer.

Constraints and risks:

- Tester mode must not weaken real-target-safe behavior, auth validation, Bounty Mode, reporting, or workspace safety.
- Tester keys should not require a network licensing service yet.

## Stage 3 — Key Issuance Workflow Simplification

Status: Implemented

Objective:

- Make key generation repeatable for the operator without ad hoc manual steps.

Files likely involved:

- `core/license_manager.py`
- `core/scanner.py`
- `docs/key_issuance_workflow.md`
- `PAID_RELEASE_CHECKLIST.md`

Intended outcome:

- The operator can issue dev/tester/customer keys with consistent metadata.
- Issued keys include purpose, tier/access label, customer or tester label, issue date, expiry date, and license ID.
- Key issuance guidance avoids storing secrets or customer-specific material in the repo.
- `license issue-dev` and `license issue-tester` support clear duration values such as `14d`, preserve plain key output, and can optionally write issuance metadata to JSON for operator tracking.

Constraints and risks:

- Keep issuance local/offline unless a future phase explicitly adds a licensing service.
- Do not overbuild billing, CRM, or subscription infrastructure.

## Stage 4 — Module Access / Tier Policy Clarification

Status: Implemented

Objective:

- Define what each access level can do and make module gating predictable.

Files likely involved:

- `core/module_runner.py`
- `core/license_manager.py`
- `docs/access_tiers.md`
- `docs/configuration.md`

Intended outcome:

- Free, tester, pro, commercial, and enterprise access behavior is documented.
- Module gating is explainable and consistent with product/service positioning.
- Operators know which features are available in tester and paid builds.
- `docs/access_tiers.md` defines the current policy: tester keys get core + selected safe modules, development and paid tiers get the full optional module set, and missing/invalid/expired licenses remain blocked before scanning.
- `license status` and scan startup output surface the active module access label without exposing license secrets.

Constraints and risks:

- Do not reduce current scanner capabilities accidentally.
- Avoid confusing service presets, Bounty Mode, and module access tiers.

## Stage 5 — Tester vs Paid Documentation Split

Status: Implemented

Objective:

- Separate private tester onboarding from paid customer delivery instructions.

Files likely involved:

- `docs/tester_access.md`
- `PRIVATE_INSTALL.md`
- `PRIVATE_RELEASE.md`
- `PAID_RELEASE_CHECKLIST.md`
- `SALES.md`

Intended outcome:

- Testers get a short, low-friction setup path.
- Paid customers get a commercial install and activation path.
- Existing paid release docs remain accurate, but no longer carry the whole access story.
- `docs/tester_access.md` is the tester/private evaluation path.
- `PRIVATE_INSTALL.md`, `PRIVATE_RELEASE.md`, `PAID_RELEASE_CHECKLIST.md`, and `SALES.md` remain paid/private customer-facing.

Constraints and risks:

- Do not delete paid release documentation.
- Keep claims realistic and avoid implying billing automation exists before it does.

## Stage 6 — Metadata / Runtime Visibility

Status: Implemented

Objective:

- Surface access state in operator-facing places without leaking keys or sensitive account data.

Files likely involved:

- `core/scanner.py`
- `core/reporting/delivery_bundle.py`
- `core/product_registry.py`
- `core/workspace_portability.py`

Intended outcome:

- Runtime summaries can show access class such as tester, pro, commercial, or enterprise.
- Delivery bundles and run metadata can include sanitized access context when useful.
- Workspace export/import preserves safe access metadata without including license secrets.
- JSON/HTML reports, delivery bundle metadata, and run registry entries include sanitized license execution context.
- License IDs are masked and raw license keys are excluded/redacted.

Constraints and risks:

- Never serialize raw keys, signatures, bearer tokens, cookies, or local license files into reports, bundles, registries, or workspace archives.
- Keep existing report schema stable unless a future implementation explicitly adds safe metadata fields.

## Stage 7 — Future Paid Path Readiness

Status: Implemented

Objective:

- Prepare for paid distribution without prematurely building a SaaS licensing platform.

Files likely involved:

- `docs/access_tiers.md`
- `docs/key_issuance_workflow.md`
- `PAID_RELEASE_CHECKLIST.md`
- future licensing service docs if needed

Intended outcome:

- SentinelHunter can continue using offline keys for private distribution.
- The model leaves room for later paid tiers, enterprise contracts, or optional online activation.
- The business path stays compatible with the existing service-delivery and Bounty Mode workflows.
- `license issue-paid` creates offline paid/private customer keys for `pro`, `private`, `commercial`, and `enterprise` tiers.
- `docs/paid_private_access.md` documents paid/private tiers, issuance, activation checks, and delivery rules.
- Tester, development, and paid/private paths are documented as separate access tracks.

Constraints and risks:

- Do not add payment processing, CRM, or subscription enforcement until revenue workflow proves the need.
- Do not block private tester feedback behind a heavy commercial process.
- Do not use tester or development keys as paid customer entitlement.

## Documentation Alignment Notes

- The current paid/private docs remain valid for strict private paid delivery.
- The tester-specific path now lives in `docs/tester_access.md`; it is not a replacement for the current license system or paid delivery docs.
- The paid/private customer path now lives in `docs/paid_private_access.md`, `PRIVATE_INSTALL.md`, `PRIVATE_RELEASE.md`, and `PAID_RELEASE_CHECKLIST.md`.
- The engineering roadmap stays complete through Phase 11. This roadmap is a post-engineering access and distribution track.

## Roadmap Closure

The Key & Access Roadmap is complete for the current offline/private distribution model.

Future work should only add online activation, payment systems, subscription enforcement, or CRM integration after real customer operations prove the need.
