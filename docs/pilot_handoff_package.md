# Pilot Handoff Package

The pilot handoff package is an operator checklist for deciding whether an existing local scan/report set is ready to share with a pilot or customer. It inspects completed report artifacts and helps keep scanner roadmap validation separate from GUI, EXE, build, and packaging work.

## Operator Workflow

1. Run the release smoke check.
2. Run the pilot readiness check.
3. Run the authorized scan against the approved local, staging, or scoped target.
4. Collect the generated JSON and HTML reports.
5. Confirm the report quality fields are present.
6. Include business logic dry-run output only when the supplied evidence is authorized and controlled.
7. Exclude logs, database files, cookies, tokens, raw secrets, build outputs, dist outputs, and internal workspace artifacts.

## Required Report Fields

- `generated_at_utc`
- `generated_at_local`
- `timezone`
- `discovery_quality`
- `auth_quality`
- `report_confidence`
- `input_quality`
- `business_logic_quality`
- `client_ready`
- `client_ready_blockers`
- `quality_warnings`
- `validated_findings`
- `validated_auth_findings`

## Common Blockers

- `discovery_seed_only`: discovery only covered the seed URL.
- `input_quality_low`: the scan had too few actionable inputs.
- `auth_quality_not_strong`: auth-sensitive findings were present without strong auth quality.
- `no_client_reportable_findings`: findings were not validated or client-reportable.
- `business_logic_insufficient_evidence`: business logic evidence did not meet the dry-run proof threshold.

## What To Exclude

Do not include database files, `.env` files, cookies, tokens, logs, raw secrets, build internals, dist internals, or unreviewed raw traffic captures in a pilot handoff package.

GUI/EXE is intentionally excluded from this pilot handoff phase. EXE packaging, GUI validation, and PyInstaller work must remain separate from the scanner roadmap handoff package.
