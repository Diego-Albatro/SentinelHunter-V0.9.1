# Release Baseline Checklist

Step 7 establishes a local release baseline before EXE packaging or release tagging. The goal is to confirm that the scanner accuracy work, report quality work, business logic dry-run foundation, and URL/report regressions still pass from the current source tree.

## Must Be Clean Before Release

- Scanner accuracy checks pass.
- Report quality checks pass.
- Business logic dry-run checks pass.
- GUI or image work is not mixed into the scanner accuracy baseline.
- No uncommitted database, report, log, `dist`, or `build` artifacts are included in the release baseline.
- No external-target smoke checks are used for release readiness.

## Commands

Run the default local source checks:

```bat
.\.venv_license\Scripts\python.exe tools\release_smoke_check.py
```

Run the default checks plus the optional localhost-only scan:

```bat
.\.venv_license\Scripts\python.exe tools\release_smoke_check.py --include-local-scan
```

The optional scan is limited to `http://localhost:3000` and is disabled by default.

## Packaging Order

EXE packaging should happen only after the smoke check passes. GUI/EXE packaging work should be separate from the scanner accuracy baseline if GUI files are dirty, so release review can distinguish scanner correctness from packaging changes.

Do not run Docker, external targets, or destructive workflows as part of this baseline unless a separate, explicitly approved validation step requires them.
