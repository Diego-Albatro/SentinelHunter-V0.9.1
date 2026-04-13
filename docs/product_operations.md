# Product Operations Workflow

This guide covers the Phase 10 local product foundation: persistent run records, product profiles, run navigation, safe metadata export/import, dashboard generation, and conservative cleanup.

## Run Registry

Bundle-capable scans are registered in:

```text
.sentinelhunter/run_registry.json
```

Each registry record stores sanitized metadata only:

- run id
- target with secret-like query values redacted
- timestamp
- preset and mode
- safe-mode state
- review state
- delivery and handoff readiness
- bundle path
- primary artifact path
- validated and suppressed finding counts
- archive path when available

The registry intentionally does not store raw cookies, bearer tokens, credential files, or raw request bodies.

## Product Profiles

Product profiles live in:

```text
configs/product_profiles.json
```

Profiles are reusable operator defaults layered on top of existing presets. They can set output roots, delivery bundle behavior, zip export, review defaults, service tags, pricing labels, and registry path.

Example:

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --product-profile client-handoff
```

Safe profiles should use `client-delivery` or another real-target-safe preset for external endpoint work.

## Run Navigation Commands

List runs:

```powershell
python -m core.scanner runs list
```

Filter runs:

```powershell
python -m core.scanner runs list --review-state approved_for_client
python -m core.scanner runs list --preset client-delivery
python -m core.scanner runs list --target users
python -m core.scanner runs list --delivery-ready true
```

Show one run:

```powershell
python -m core.scanner runs detail <run_id>
```

Inspect the underlying handoff bundle:

```powershell
python -m core.scanner bundle inspect delivery_bundles/client_handoff/sentinelhunter_<run_id>
```

## Export And Import

Export sanitized registry metadata:

```powershell
python -m core.scanner runs export .sentinelhunter/run_registry_export.json
```

Import metadata in another checkout or operator machine:

```powershell
python -m core.scanner runs import .sentinelhunter/run_registry_export.json
```

Export/import is for catalog metadata and artifact references. It does not move raw credentials or replace Phase 9 delivery bundle zip export.

For cross-environment handoff that includes bundles, use portable workspaces:

```powershell
python -m core.scanner workspace export .sentinelhunter/workspace_export.zip --run-id <run_id>
python -m core.scanner workspace inspect .sentinelhunter/workspace_export.zip
python -m core.scanner workspace import .sentinelhunter/workspace_export.zip --destination-dir imported_workspaces --registry-path .sentinelhunter/imported_registry.json
```

## Local Run Index

Generate a static local HTML index:

```powershell
python -m core.scanner runs dashboard
```

Default output:

```text
.sentinelhunter/run_index.html
```

This is a local operator index, not a public dashboard or SaaS UI.

## Retention And Cleanup

Cleanup is conservative. By default it lists candidates only:

```powershell
python -m core.scanner runs cleanup --older-than-days 30
```

Mark records as archived without deleting artifacts:

```powershell
python -m core.scanner runs cleanup --older-than-days 30 --mark-archived
```

Archived runs are hidden from normal listing unless requested:

```powershell
python -m core.scanner runs list --include-archived
```

This workflow does not delete bundles or reports. Operators should manually review artifacts before any destructive filesystem cleanup.

## Recommended Product Workflow

1. Create or confirm an engagement manifest.
2. Run a safe product profile such as `client-handoff`.
3. Confirm reports and bundle generation.
4. Confirm the run appears in `runs list`.
5. Inspect the run with `runs detail <run_id>`.
6. Inspect the bundle with `bundle inspect <bundle_path>`.
7. Export registry metadata if another operator needs catalog context.
8. Generate a local dashboard when reviewing multiple runs.
9. Archive old registry records only after human review.
