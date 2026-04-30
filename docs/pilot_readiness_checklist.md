# Pilot Readiness Checklist

This checklist is the bridge between the scanner roadmap baseline and a pilot or customer-facing service-delivery workflow. It verifies that the local source tree can pass the release smoke baseline and that the offline business-logic dry-run examples produce an operator-ready confirmed result.

## What This Validates

- Release smoke checks can be launched through the current Python environment.
- Business logic dry-run templates produce a confirmed `business_logic_bug` finding.
- Optional local Juice Shop validation, when explicitly requested, checks that generated JSON reports include report quality fields.
- The stable scanner roadmap baseline is ready for pilot workflow review.

## What This Does Not Validate

- GUI behavior.
- EXE packaging.
- PyInstaller output.
- External target scans.
- Live business-logic replay.
- Destructive or production-impacting workflows.

## Commands

Default readiness check:

```bat
.\.venv_license\Scripts\python.exe tools\pilot_readiness_check.py
```

Optional localhost-only Juice Shop scan:

```bat
.\.venv_license\Scripts\python.exe tools\pilot_readiness_check.py --include-local-juiceshop-scan
```

The optional scan is restricted to `http://localhost:3000`. External targets are not allowed for this readiness helper.

GUI and EXE work are intentionally excluded. Packaging should remain separate from the scanner roadmap baseline so pilot readiness is not mixed with GUI or build-system changes.
