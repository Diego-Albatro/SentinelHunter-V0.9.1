# Phase 11 Portable Workspace Index

Phase 11 adds cross-environment portability for SentinelHunter product runs.

Use these assets in order:

1. Review `docs/portable_workspaces.md`.
2. Confirm runs exist with `python -m core.scanner runs list`.
3. Export selected or filtered runs with `python -m core.scanner workspace export`.
4. Inspect the archive with `python -m core.scanner workspace inspect`.
5. Move the zip archive to another environment.
6. Import with `python -m core.scanner workspace import`.
7. Confirm rehydrated runs with `python -m core.scanner runs list --registry-path <new_registry>`.
8. Inspect rehydrated bundles with `python -m core.scanner bundle inspect <bundle_path>`.

The portable workspace archive includes sanitized registry metadata, delivery bundle directories, workspace metadata, and checksum coverage. It does not include raw auth files, cookies, bearer tokens, or scanner secrets.
