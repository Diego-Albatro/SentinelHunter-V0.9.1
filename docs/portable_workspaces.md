# Portable Workspaces

Portable workspaces solve the cross-machine handoff problem: registry export alone records run metadata, but it does not move the delivery bundle artifacts. A workspace export packages selected registry records and their sanitized bundles into one transferable zip.

## Archive Structure

```text
workspace_export/
  registry.json
  bundles/
    sentinelhunter_<run_id>/
      reports/
      evidence/
      summaries/
      run_metadata/
      handoff/
  metadata/
    export_manifest.json
  checksums.json
```

The export process verifies each source bundle before packaging it. The workspace archive then receives its own checksum manifest covering registry metadata, bundle files, evidence summaries, reports, and export metadata.

## Export All Runs

```powershell
python -m core.scanner workspace export .sentinelhunter/workspace_export.zip
```

Use a specific registry when needed:

```powershell
python -m core.scanner workspace export .sentinelhunter/workspace_export.zip --registry-path .sentinelhunter/run_registry.json
```

## Selective Export

Export by run id:

```powershell
python -m core.scanner workspace export .sentinelhunter/selected_workspace.zip --run-id <run_id>
```

Export by filter:

```powershell
python -m core.scanner workspace export .sentinelhunter/client_ready.zip --review-state approved_for_client --delivery-ready true
python -m core.scanner workspace export .sentinelhunter/client_delivery.zip --preset client-delivery
python -m core.scanner workspace export .sentinelhunter/users_runs.zip --target users
```

## Inspect Before Sending

```powershell
python -m core.scanner workspace inspect .sentinelhunter/workspace_export.zip
```

Inspect shows:

- run count
- run ids
- targets
- presets
- validated and suppressed counts
- checksum verification state
- bundle availability

Do not hand off an archive unless integrity is verified.

## Import And Rehydrate

Import into a new environment:

```powershell
python -m core.scanner workspace import .sentinelhunter/workspace_export.zip --destination-dir imported_workspaces --registry-path .sentinelhunter/imported_registry.json
```

The import process:

- validates workspace checksums
- extracts the archive using safe path checks
- verifies imported bundle checksums
- rewrites registry paths to the new local bundle location
- merges records into the destination registry

After import:

```powershell
python -m core.scanner runs list --registry-path .sentinelhunter/imported_registry.json
python -m core.scanner runs detail <run_id> --registry-path .sentinelhunter/imported_registry.json
python -m core.scanner bundle inspect imported_workspaces/<workspace>/workspace_export/bundles/sentinelhunter_<run_id>
```

## Safety Notes

- Workspace export reuses SentinelHunter sanitization before writing archive contents.
- Registry paths inside the portable archive are relative.
- Imported registry records are rehydrated to local paths in the destination environment.
- Raw auth files, bearer tokens, cookies, and credential material are not included.
- Tampered archives fail integrity validation before import.

## When To Use

Use registry export/import for catalog metadata only. Use workspace export/import when another operator needs the full review package, including reports, evidence summaries, handoff notes, and bundle metadata.
