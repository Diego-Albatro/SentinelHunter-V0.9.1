# Operator Handoff

This checklist lets one operator hand SentinelHunter to another operator, early customer, or partner without undocumented steps.

## Handoff Contents

- Repository checkout or release archive.
- Installation guide: `docs/installation_guide.md`.
- Quickstart: `docs/setup_quickstart.md`.
- CLI contract: `docs/cli_contract.md`.
- Config guide: `docs/configuration.md`.
- Example configs under `configs/`.
- Demo workflow: `docs/demo_workflows.md`.
- Bundle guide: `docs/findings_bundle.md`.
- Troubleshooting guide: `docs/troubleshooting.md`.

## Minimum Operator Knowledge

The receiving operator should know:

- how to activate a Python virtual environment
- how to run PowerShell commands from the repository root
- where auth context files are stored
- which target is authorized
- which scan mode is approved
- where generated reports are written
- how to package a session bundle

## Before Handoff

- Run `python -m core.scanner license status`.
- Run the baseline self-test if the local demo target is available.
- Run a config-driven scan with `configs/demo_localhost_scan.json`.
- Package one session bundle.
- Confirm no real tokens are present in docs or example configs.

## After Handoff

Ask the receiving operator to run:

```powershell
python -m core.scanner scan --config configs/demo_localhost_scan.json
```

Then ask them to package the generated JSON report:

```powershell
python tools\package_scan_session.py --report-json reports\config_demo\report_<scan_id>.json --out-dir bundles --zip
```

If both commands work, the handoff is operationally complete.
