# Phase 9 Service Operations

Phase 9 adds monetized-service discipline around SentinelHunter delivery bundles. It introduces engagement manifests, review states, handoff package artifacts, audience summaries, runbooks, zip export, checksum records, and bundle inspection.

## Recommended Flow

1. Prepare an engagement manifest: [engagement_manifest.example.json](../configs/engagement_manifest.example.json)
2. Run a preset-driven client delivery scan:

```powershell
python -m core.scanner scan --engagement-manifest configs/engagement_manifest.example.json --review-state internal_review --delivery-bundle
```

3. Review the bundle under `delivery_bundles/`.
4. Approve only after manual operator review:

```powershell
python -m core.scanner scan --engagement-manifest configs/engagement_manifest.example.json --review-state approved_for_client --export-zip
```

5. Inspect the generated bundle:

```powershell
python -m core.scanner bundle inspect delivery_bundles/example_client/sentinelhunter_<scan_id>
```

## Review States

- `internal_review`: default safe state. Suitable for operator review, not automatically client-approved.
- `approved_for_client`: explicit approval state for client handoff.
- `on_hold`: blocks handoff readiness in metadata.

## Phase 9 Artifacts

Bundles now include:

- `handoff/HANDOFF.md`
- `handoff/PRIMARY_ARTIFACT.txt`
- `summaries/executive_summary.md`
- `summaries/technical_summary.md`
- `summaries/service_runbook.md`
- `run_metadata/service_metadata.json`
- `run_metadata/deliverable_manifest.json`
- `run_metadata/checksums.json`
- optional `.zip` archive when `--export-zip` is supplied

The workflow remains packaging-focused. It does not change scanner detection, auth-diff validation, or report severity behavior.
