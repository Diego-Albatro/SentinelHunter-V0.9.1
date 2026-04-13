# Service Operations Runbook

Use this runbook for paid or pilot SentinelHunter engagements where delivery discipline matters.

## Engagement Setup

Create or copy an engagement manifest:

```powershell
configs\engagement_manifest.example.json
```

Required manifest fields:

- `target`
- `authorization_acknowledged: true`
- `preset`
- `review_state`

Recommended fields:

- `client_name`
- `project_name`
- `engagement_name`
- `operator`
- `scope_notes`
- `pricing_tier`
- `service_tags`
- `out_dir`
- `bundle_dir`

## Review-State Discipline

- Start with `internal_review`.
- Use `on_hold` when scope, authorization, or evidence quality needs clarification.
- Use `approved_for_client` only after manual report and bundle review.

## Commands

Internal review run:

```powershell
python -m core.scanner scan --engagement-manifest configs/engagement_manifest.example.json --review-state internal_review --delivery-bundle
```

Approved archive run:

```powershell
python -m core.scanner scan --engagement-manifest configs/engagement_manifest.example.json --review-state approved_for_client --export-zip
```

Inspect bundle:

```powershell
python -m core.scanner bundle inspect delivery_bundles/example_client/sentinelhunter_<scan_id>
```

## Handoff Checklist

- Confirm `run_metadata/metadata.json` has the expected client/project/preset.
- Confirm `review_state` is correct.
- Confirm `handoff_ready` is true before client delivery.
- Confirm `run_metadata/checksums.json` exists and inspect reports integrity as verified.
- Open `handoff/PRIMARY_ARTIFACT.txt` and verify the referenced artifact exists.
- Read `summaries/executive_summary.md` and `summaries/technical_summary.md`.
- Confirm no real credentials, cookies, bearer tokens, or local secrets are present.

## Commercial Metadata

The bundle records optional `pricing_tier` and `service_tags` for internal service organization. It does not implement billing, invoicing, payment processing, or CRM behavior.
