# Exportable Findings Bundle

Phase 4 adds a repeatable bundle command that packages generated reports and review metadata into one inspectable session folder.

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
