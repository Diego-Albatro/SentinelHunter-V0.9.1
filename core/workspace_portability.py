import hashlib
import json
import shutil
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

from core.product_registry import (
    REGISTRY_SCHEMA_VERSION,
    get_run,
    list_runs,
    read_registry,
    write_registry,
)
from core.reporting.delivery_bundle import (
    _read_json,
    _redact_sensitive,
    _redact_url,
    inspect_delivery_bundle,
)


WORKSPACE_SCHEMA_VERSION = "1.0"
WORKSPACE_ROOT_NAME = "workspace_export"


def _utc_now():
    return datetime.utcnow().isoformat() + "Z"


def _safe_name(value):
    text = "".join(
        char if char.isalnum() or char in "._-" else "-"
        for char in str(value or "workspace").strip()
    ).strip(".-")
    return text or "workspace"


def _file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _bytes_sha256(data):
    return hashlib.sha256(data).hexdigest()


def _write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_redact_sensitive(payload), indent=2), encoding="utf-8")


def _is_text_artifact(path):
    return Path(path).suffix.lower() in {
        ".json",
        ".md",
        ".txt",
        ".html",
        ".htm",
        ".csv",
        ".xml",
        ".yaml",
        ".yml",
    }


def _copy_sanitized_tree(source_root, destination_root):
    source = Path(source_root)
    destination = Path(destination_root)
    for path in sorted(source.rglob("*")):
        rel_path = path.relative_to(source)
        target = destination / rel_path
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if _is_text_artifact(path):
            if path.suffix.lower() == ".json":
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                    _write_json(target, payload)
                except Exception:
                    target.write_text(
                        str(_redact_sensitive(path.read_text(encoding="utf-8", errors="replace"))),
                        encoding="utf-8",
                    )
            else:
                target.write_text(
                    str(_redact_sensitive(path.read_text(encoding="utf-8", errors="replace"))),
                    encoding="utf-8",
                )
        else:
            shutil.copy2(path, target)


def _workspace_checksums(workspace_root):
    root = Path(workspace_root)
    checksums = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(root).as_posix()
        if rel_path == "checksums.json":
            continue
        checksums[rel_path] = _file_sha256(path)
    return {
        "algorithm": "sha256",
        "generated_at": _utc_now(),
        "files": checksums,
    }


def _create_workspace_zip(workspace_root, archive_path):
    root = Path(workspace_root)
    archive = Path(archive_path)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                handle.write(path, (Path(WORKSPACE_ROOT_NAME) / path.relative_to(root)).as_posix())
    return archive


def _assert_safe_zip_member(name):
    path = Path(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Unsafe workspace archive member: {name}")
    if not str(name).replace("\\", "/").startswith(f"{WORKSPACE_ROOT_NAME}/"):
        raise ValueError(f"Unexpected workspace archive member: {name}")


def _zip_entries(archive_path):
    try:
        with zipfile.ZipFile(archive_path) as archive:
            entries = archive.namelist()
            for name in entries:
                _assert_safe_zip_member(name)
            return entries
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid workspace archive: {archive_path}") from exc


def _read_zip_json(archive, rel_path):
    name = f"{WORKSPACE_ROOT_NAME}/{rel_path}"
    try:
        return json.loads(archive.read(name).decode("utf-8-sig"))
    except KeyError as exc:
        raise ValueError(f"Workspace archive missing {name}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Workspace archive contains invalid JSON: {name}") from exc


def _verify_archive_checksums(archive_path):
    entries = _zip_entries(archive_path)
    with zipfile.ZipFile(archive_path) as archive:
        manifest = _read_zip_json(archive, "checksums.json")
        files = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(files, dict):
            raise ValueError("Workspace checksum manifest is missing a files object.")

        missing = []
        mismatches = []
        for rel_path, expected_hash in files.items():
            name = f"{WORKSPACE_ROOT_NAME}/{rel_path}"
            if name not in entries:
                missing.append(rel_path)
                continue
            actual_hash = _bytes_sha256(archive.read(name))
            if actual_hash != expected_hash:
                mismatches.append(rel_path)

    return {
        "verified": not missing and not mismatches,
        "files_checked": len(files),
        "missing": missing,
        "mismatches": mismatches,
    }


def _select_runs(registry_path=None, run_ids=None, filters=None):
    filters = filters or {}
    if run_ids:
        selected = []
        seen = set()
        for run_id in run_ids:
            run = get_run(run_id, registry_path=registry_path)
            if run.get("run_id") not in seen:
                selected.append(run)
                seen.add(run.get("run_id"))
        return selected

    return list_runs(
        registry_path=registry_path,
        review_state=filters.get("review_state"),
        preset=filters.get("preset"),
        target=filters.get("target"),
        delivery_ready=filters.get("delivery_ready"),
        include_archived=filters.get("include_archived", False),
    )


def _portable_run_entry(run, bundle_name):
    entry = dict(run)
    primary_artifact = str(entry.get("primary_artifact") or "")
    bundle_rel = f"bundles/{bundle_name}"
    entry["target"] = _redact_url(entry.get("target") or "")
    entry["bundle_path"] = bundle_rel
    entry["metadata_path"] = f"{bundle_rel}/run_metadata/metadata.json"
    entry["primary_artifact_path"] = f"{bundle_rel}/{primary_artifact}" if primary_artifact else ""
    entry["archive_path"] = None
    entry["workspace_portable"] = True
    return _redact_sensitive(entry)


def export_workspace(archive_path, registry_path=None, run_ids=None, filters=None):
    selected_runs = _select_runs(registry_path=registry_path, run_ids=run_ids, filters=filters)
    if not selected_runs:
        raise ValueError("No registry runs matched the workspace export selection.")

    with tempfile.TemporaryDirectory() as temp_dir:
        workspace_root = Path(temp_dir) / WORKSPACE_ROOT_NAME
        bundles_root = workspace_root / "bundles"
        metadata_root = workspace_root / "metadata"
        bundles_root.mkdir(parents=True, exist_ok=True)
        metadata_root.mkdir(parents=True, exist_ok=True)

        portable_runs = []
        bundle_summaries = []
        for run in selected_runs:
            bundle_path = Path(str(run.get("bundle_path") or ""))
            if not bundle_path.exists():
                raise ValueError(f"Bundle path does not exist for run {run.get('run_id')}: {bundle_path}")

            bundle_summary = inspect_delivery_bundle(bundle_path)
            integrity = bundle_summary.get("integrity") or {}
            if not integrity.get("verified"):
                raise ValueError(f"Bundle integrity failed before export for run {run.get('run_id')}: {bundle_path}")

            bundle_name = _safe_name(bundle_path.name or f"sentinelhunter_{run.get('run_id')}")
            destination_bundle = bundles_root / bundle_name
            _copy_sanitized_tree(bundle_path, destination_bundle)
            _rehydrate_bundle_metadata(destination_bundle, portable=True)
            portable_runs.append(_portable_run_entry(run, bundle_name))
            bundle_summaries.append({
                "run_id": run.get("run_id"),
                "bundle": f"bundles/{bundle_name}",
                "integrity": integrity,
            })

        registry_payload = {
            "registry_schema_version": REGISTRY_SCHEMA_VERSION,
            "exported_at": _utc_now(),
            "runs": portable_runs,
        }
        _write_json(workspace_root / "registry.json", registry_payload)
        _write_json(metadata_root / "export_manifest.json", {
            "workspace_schema_version": WORKSPACE_SCHEMA_VERSION,
            "exported_at": _utc_now(),
            "source_registry": str(registry_path or ""),
            "run_count": len(portable_runs),
            "run_ids": [run.get("run_id") for run in portable_runs],
            "bundles": bundle_summaries,
        })
        _write_json(workspace_root / "checksums.json", _workspace_checksums(workspace_root))

        archive = _create_workspace_zip(workspace_root, archive_path)

    summary = inspect_workspace_archive(archive)
    return {
        "archive_path": str(archive),
        "run_count": summary.get("run_count"),
        "integrity": summary.get("integrity"),
        "run_ids": summary.get("run_ids"),
    }


def inspect_workspace_archive(archive_path):
    archive = Path(archive_path)
    if not archive.exists() or not archive.is_file():
        raise ValueError(f"Workspace archive not found: {archive}")

    entries = _zip_entries(archive)
    integrity = _verify_archive_checksums(archive)
    with zipfile.ZipFile(archive) as handle:
        registry = _read_zip_json(handle, "registry.json")
        manifest = _read_zip_json(handle, "metadata/export_manifest.json")

    runs = list(registry.get("runs") or []) if isinstance(registry, dict) else []
    targets = sorted({str(run.get("target") or "") for run in runs if run.get("target")})
    presets = sorted({str(run.get("preset") or "none") for run in runs})
    bundle_paths = [
        f"{WORKSPACE_ROOT_NAME}/{run.get('bundle_path')}"
        for run in runs
        if run.get("bundle_path")
    ]
    bundle_availability = {
        path: any(name == path or name.startswith(f"{path}/") for name in entries)
        for path in bundle_paths
    }

    return _redact_sensitive({
        "archive_path": str(archive),
        "workspace_schema_version": manifest.get("workspace_schema_version"),
        "run_count": len(runs),
        "run_ids": [run.get("run_id") for run in runs],
        "targets": targets,
        "presets": presets,
        "integrity": integrity,
        "bundle_availability": bundle_availability,
        "validated_findings": sum(int(run.get("validated_findings") or 0) for run in runs),
        "validated_auth_findings": sum(int(run.get("validated_auth_findings") or 0) for run in runs),
        "suppressed_findings": sum(int(run.get("suppressed_findings") or 0) for run in runs),
    })


def _safe_extract_workspace(archive_path, destination_dir):
    destination_root = Path(destination_dir)
    destination_root.mkdir(parents=True, exist_ok=True)
    base_name = _safe_name(Path(archive_path).stem)
    extract_root = destination_root / base_name
    counter = 1
    while extract_root.exists():
        extract_root = destination_root / f"{base_name}-{counter}"
        counter += 1

    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.infolist():
            _assert_safe_zip_member(member.filename)
            target = (extract_root / member.filename).resolve()
            if not str(target).startswith(str(extract_root.resolve())):
                raise ValueError(f"Unsafe workspace archive extraction target: {member.filename}")
        archive.extractall(extract_root)

    return extract_root / WORKSPACE_ROOT_NAME


def _rehydrate_bundle_metadata(bundle_path, workspace_root=None, portable=False):
    metadata_path = Path(bundle_path) / "run_metadata" / "metadata.json"
    if not metadata_path.exists():
        return
    metadata = _read_json(metadata_path)
    if not isinstance(metadata, dict):
        return
    metadata["archive_path"] = None
    if workspace_root is not None:
        metadata["workspace_import_path"] = str(workspace_root)
    if portable:
        metadata["workspace_portable"] = True
    _write_json(metadata_path, metadata)


def import_workspace(archive_path, destination_dir="imported_workspaces", registry_path=None):
    summary = inspect_workspace_archive(archive_path)
    integrity = summary.get("integrity") or {}
    if not integrity.get("verified"):
        raise ValueError("Workspace archive integrity verification failed.")

    workspace_root = _safe_extract_workspace(archive_path, destination_dir)
    registry_payload = _read_json(workspace_root / "registry.json")
    runs = list(registry_payload.get("runs") or []) if isinstance(registry_payload, dict) else []

    rehydrated_runs = []
    for run in runs:
        if not isinstance(run, dict) or not run.get("run_id"):
            continue
        bundle_rel = str(run.get("bundle_path") or "")
        bundle_path = workspace_root / bundle_rel
        if not bundle_path.exists():
            raise ValueError(f"Imported workspace is missing bundle for run {run.get('run_id')}: {bundle_rel}")

        _rehydrate_bundle_metadata(bundle_path, workspace_root)
        bundle_summary = inspect_delivery_bundle(bundle_path)
        if not (bundle_summary.get("integrity") or {}).get("verified"):
            raise ValueError(f"Imported bundle integrity failed for run {run.get('run_id')}.")

        primary_artifact = str(run.get("primary_artifact") or bundle_summary.get("primary_artifact") or "")
        rehydrated = dict(run)
        rehydrated["bundle_path"] = str(bundle_path)
        rehydrated["metadata_path"] = str(bundle_path / "run_metadata" / "metadata.json")
        rehydrated["primary_artifact_path"] = str(bundle_path / primary_artifact) if primary_artifact else ""
        rehydrated["archive_path"] = None
        rehydrated["workspace_import_path"] = str(workspace_root)
        rehydrated["imported_at"] = _utc_now()
        rehydrated_runs.append(_redact_sensitive(rehydrated))

    registry = read_registry(registry_path)
    existing = {
        str(run.get("run_id")): run
        for run in registry.get("runs") or []
        if run.get("run_id")
    }
    for run in rehydrated_runs:
        existing[str(run["run_id"])] = run
    registry["runs"] = list(existing.values())
    written_path = write_registry(registry, registry_path)

    return {
        "registry_path": str(written_path),
        "workspace_path": str(workspace_root),
        "run_count": len(rehydrated_runs),
        "run_ids": [run.get("run_id") for run in rehydrated_runs],
        "integrity": integrity,
    }
