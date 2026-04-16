# Windows EXE Packaging

SentinelHunter ships as a Python CLI during development. For tester or private customer delivery on Windows, build a PyInstaller `onedir` package so the executable can run without a Python install while still keeping bundled resources inspectable.

## Packaging Mode

The supported Windows package is `onedir`:

- safer for a CLI with reports, bundles, configs, registry files, and workspace exports
- easier to inspect than a compressed `onefile` executable
- easier for antivirus tooling and testers to reason about
- avoids runtime extraction surprises when generating reports or bundles

The generated executable is:

```powershell
dist\sentinelhunter\sentinelhunter.exe
```

PyInstaller stores bundled runtime resources under `dist\sentinelhunter\_internal\`. Operators should copy the full `dist\sentinelhunter\` directory, not just the `.exe`.

## Build Prerequisites

Install runtime and build dependencies in a clean virtual environment:

```powershell
python -m pip install -r requirements.txt
python -m pip install -r requirements-build.txt
```

## Build Command

Use the repository build wrapper:

```powershell
powershell -ExecutionPolicy Bypass -File tools\build_windows_exe.ps1
```

The wrapper runs PyInstaller with:

```powershell
python -m PyInstaller --clean --noconfirm packaging\windows\sentinelhunter.spec
```

## Included Resources

The spec includes only runtime-safe resources:

- `core/wordlists/`
- `configs/`
- `docs/`
- top-level install/release notes
- Rich console Unicode-width data needed for stable table/panel rendering

The package intentionally excludes generated runtime output and sensitive files:

- `tests/`
- `reports/`
- `delivery_bundles/`
- `.sentinelhunter/`
- cookies, bearer tokens, private keys, and local user auth files

## Running The EXE

From the package directory:

```powershell
cd dist\sentinelhunter
.\sentinelhunter.exe --help
.\sentinelhunter.exe license status
```

The EXE preserves the same command contract as the Python CLI:

```powershell
.\sentinelhunter.exe scan --url http://localhost:3000/api/users?id=1 --mode quick --no-crawl --report --report-formats json,html
.\sentinelhunter.exe license activate <LICENSE_KEY>
.\sentinelhunter.exe bundle inspect delivery_bundles\sentinelhunter_<scan_id>
.\sentinelhunter.exe workspace inspect .sentinelhunter\workspace_export.zip
.\sentinelhunter.exe runs list
```

## Output Locations

Generated output remains relative to the current working directory unless the operator passes explicit paths:

- reports: `reports/`
- delivery bundles: `delivery_bundles/`
- run registry: `.sentinelhunter/run_registry.json`
- imported workspaces: `imported_workspaces/`

For clean tester delivery, copy the full `dist\sentinelhunter\` folder to a new location and run the executable from that folder.

## Smoke Test Checklist

After building, verify:

```powershell
dist\sentinelhunter\sentinelhunter.exe --help
dist\sentinelhunter\sentinelhunter.exe license status
dist\sentinelhunter\sentinelhunter.exe license issue-tester --tester "Smoke Test" --duration 1d --plain
dist\sentinelhunter\sentinelhunter.exe runs profiles
dist\sentinelhunter\sentinelhunter.exe workspace export smoke_workspace.zip --registry-path .sentinelhunter\run_registry.json
```

For a local scan smoke test, run against an authorized local endpoint only:

```powershell
dist\sentinelhunter\sentinelhunter.exe scan --url http://127.0.0.1:3000/api/users?id=1 --mode quick --no-crawl --report --report-formats json,html --delivery-bundle
```

Expected good result:

- the CLI starts without dependency errors
- license commands work
- reports are written under `reports/`
- delivery bundles are written under `delivery_bundles/`
- registry metadata is written under `.sentinelhunter/`

## Known Limitations

- The build is Windows-focused.
- The package does not include real auth cookies, tester keys, paid keys, or local runtime state.
- Operators should run scans only against systems they are authorized to test.
- The desktop GUI has a separate supported package path documented in `docs/desktop_gui.md`.
- GUI builds must be run with `tools\build_windows_gui.ps1`; do not run or distribute PyInstaller intermediates from `build\`.
- For GUI delivery, distribute the full `dist\sentinelhunter-gui\` folder, not `dist\gui.exe` or a single executable copied out of the folder.
