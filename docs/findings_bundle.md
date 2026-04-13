# Exportable Findings Bundle

SentinelHunter supports two bundle paths:

- Phase 8 in-scan delivery bundles via `--delivery-bundle` or bundle-capable presets.
- Phase 4 post-run session packaging via `tools\package_scan_session.py`.

Use Phase 8 bundles for service handoff immediately after a scan. Use Phase 4 session packaging when you already have a report and want to package it later.

## In-Scan Delivery Bundle

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --preset client-delivery
```

The preset writes reports and a sanitized bundle under `delivery_bundles/`.

```text
delivery_bundles/
  sentinelhunter_<scan_id>/
    README.md
    reports/
      report_<scan_id>.json
      report_<scan_id>.html
    evidence/
      evidence_index.json
      auth_diff_evidence.json
    summaries/
      operator_summary.md
      findings_summary.json
      executive_summary.md
      technical_summary.md
      service_runbook.md
    run_metadata/
      metadata.json
      service_metadata.json
      deliverable_manifest.json
      checksums.json
    handoff/
      HANDOFF.md
      PRIMARY_ARTIFACT.txt
```

The bundle contains sanitized copies of the report artifacts, concise evidence summaries, and a machine-readable run metadata record.

If `--export-zip` is supplied, SentinelHunter also writes a portable zip archive next to the bundle directory.

Use the inspect command to verify readiness and integrity:

```powershell
python -m core.scanner bundle inspect delivery_bundles/example_client/sentinelhunter_<scan_id>
```

Bundle-capable scans are also recorded in the product run registry:

```text
.sentinelhunter/run_registry.json
```

Use these commands when managing many runs:

```powershell
python -m core.scanner runs list
python -m core.scanner runs detail <run_id>
python -m core.scanner runs export .sentinelhunter/run_registry_export.json
python -m core.scanner runs dashboard
```

For cross-environment handoff, use a portable workspace instead of registry export alone:

```powershell
python -m core.scanner workspace export .sentinelhunter/workspace_export.zip --run-id <run_id>
python -m core.scanner workspace inspect .sentinelhunter/workspace_export.zip
python -m core.scanner workspace import .sentinelhunter/workspace_export.zip --registry-path .sentinelhunter/imported_registry.json
```

## Bundle Command

```powershell
python tools\package_scan_session.py --report-json reports\report_<scan_id>.json --out-dir bundles --config configs/example_scan.json --zip
```

The `--config` argument is optional. When supplied, the config is copied into the bundle as redacted metadata.

## Bundle Layout

```text
bundles/
  session_<scan_id>/
    README.md
    manifest.json
    reports/
      report_<scan_id>.json
      report_<scan_id>.html
    findings/
      findings.json
    metadata/
      scan_metadata.json
      effective_config.redacted.json
```

If `--zip` is supplied, the tool also creates:

```text
bundles/session_<scan_id>.zip
```

## Manifest Contents

`manifest.json` includes:

- bundle schema version
- creation timestamp
- scan ID
- target
- mode
- generated report timestamp
- finding count
- report summary
- relative file paths
- SHA-256 hashes for packaged artifacts
- redaction metadata

## Redaction Behavior

The bundle tool redacts sensitive config keys such as:

- authorization
- token
- cookie
- secret
- password
- api_key

Reports are copied as generated. Before sharing a bundle externally, verify that report examples use placeholders such as `<USER_A_TOKEN>` and `<USER_B_TOKEN>` and do not contain real secrets.

## Operator Use

Use the bundle for:

- client delivery evidence archive
- internal review
- retest comparison
- partner handoff
- reproducibility record

The bundle does not rerun the scanner. It packages the report and metadata produced by a completed scan.
