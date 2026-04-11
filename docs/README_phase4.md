# SentinelHunter Phase 4 Product Packaging Index

Use these files in order to install, run, configure, package, and hand off SentinelHunter as a repeatable product workflow.

## 1. Install And Validate

- [Installation guide](installation_guide.md)
- [Setup quickstart](setup_quickstart.md)
- [Troubleshooting](troubleshooting.md)

## 2. Understand The Stable Command Surface

- [CLI contract](cli_contract.md)
- [Configuration guide](configuration.md)

## 3. Run A Demo Or Client Scan

- [Demo workflows](demo_workflows.md)
- Example config: `../configs/demo_localhost_scan.json`
- Template config: `../configs/example_scan.json`

## 4. Package The Result

- [Findings bundle](findings_bundle.md)
- [Session packaging](session_packaging.md)
- Packaging tool: `../tools/package_scan_session.py`

## 5. Hand Off To Another Operator

- [Operator handoff](operator_handoff.md)
- Phase 2 delivery templates: [Phase 2 index](README_phase2.md)
- Phase 3 demo notes: [Phase 3 operator notes](phase3_operator_notes.md)

## Phase 4 Done Criteria

- Stable CLI contract exists.
- Config file support exists and works.
- JSON and HTML reports can be generated from a config-driven run.
- Findings and reports can be packaged into a session bundle.
- Installation/setup docs exist.
- Demo workflow is documented.
- Another operator can install, run, package, and hand off a scan from repo docs alone.
