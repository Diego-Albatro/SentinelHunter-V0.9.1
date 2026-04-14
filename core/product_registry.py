import html
import json
import shutil
import sys
from datetime import datetime, timedelta
from pathlib import Path

from core.reporting.delivery_bundle import _read_json, _redact_sensitive, _redact_url


REGISTRY_SCHEMA_VERSION = "1.0"
DEFAULT_REGISTRY_PATH = Path(".sentinelhunter") / "run_registry.json"
DEFAULT_DASHBOARD_PATH = Path(".sentinelhunter") / "run_index.html"
DEFAULT_PRODUCT_PROFILES_PATH = Path("configs") / "product_profiles.json"


def _utc_now():
    return datetime.utcnow().isoformat() + "Z"


def _parse_timestamp(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except Exception:
        return None


def _registry_path(path=None):
    return Path(path or DEFAULT_REGISTRY_PATH)


def _bundled_default_path(path):
    bundle_root = getattr(sys, "_MEIPASS", None)
    if not bundle_root:
        return None

    candidate = Path(bundle_root) / Path(path)
    return candidate if candidate.exists() else None


def _safe_bool(value):
    return bool(value) if value is not None else False


def read_registry(registry_path=None):
    path = _registry_path(registry_path)
    if not path.exists():
        return {
            "registry_schema_version": REGISTRY_SCHEMA_VERSION,
            "updated_at": None,
            "runs": [],
        }

    payload = _read_json(path)
    if not isinstance(payload, dict):
        raise ValueError(f"Run registry must contain a JSON object: {path}")

    runs = payload.get("runs")
    if not isinstance(runs, list):
        runs = []

    return {
        "registry_schema_version": str(payload.get("registry_schema_version") or REGISTRY_SCHEMA_VERSION),
        "updated_at": payload.get("updated_at"),
        "runs": [_redact_sensitive(run) for run in runs if isinstance(run, dict)],
    }


def write_registry(registry, registry_path=None):
    path = _registry_path(registry_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "registry_schema_version": REGISTRY_SCHEMA_VERSION,
        "updated_at": _utc_now(),
        "runs": sorted(
            list(registry.get("runs") or []),
            key=lambda item: (str(item.get("timestamp") or ""), str(item.get("run_id") or "")),
            reverse=True,
        ),
    }
    path.write_text(json.dumps(_redact_sensitive(payload), indent=2), encoding="utf-8")
    return path


def _entry_from_metadata(bundle_path, metadata):
    bundle_root = Path(bundle_path)
    primary_artifact = metadata.get("primary_artifact") or ""
    primary_artifact_path = str(bundle_root / primary_artifact) if primary_artifact else ""
    execution_context = metadata.get("execution_context") if isinstance(metadata.get("execution_context"), dict) else {}
    license_context = {
        key: execution_context.get(key)
        for key in ("license_mode", "license_tier", "license_state", "license_id", "expires_at", "module_access")
        if execution_context.get(key) not in (None, "")
    }

    return _redact_sensitive({
        "run_id": metadata.get("scan_id"),
        "target": _redact_url(metadata.get("target") or ""),
        "timestamp": metadata.get("created_at"),
        "preset": metadata.get("preset"),
        "mode": metadata.get("mode"),
        "safe_mode": _safe_bool(metadata.get("safe_mode")),
        "crawl_enabled": _safe_bool(metadata.get("crawl_enabled")),
        "review_state": metadata.get("review_state"),
        "delivery_ready": _safe_bool(metadata.get("delivery_ready")),
        "handoff_ready": _safe_bool(metadata.get("handoff_ready")),
        "bundle_path": str(bundle_root),
        "metadata_path": str(bundle_root / "run_metadata" / "metadata.json"),
        "primary_artifact": primary_artifact,
        "primary_artifact_path": primary_artifact_path,
        "validated_findings": int(metadata.get("validated_findings") or 0),
        "validated_auth_findings": int(metadata.get("validated_auth_findings") or 0),
        "suppressed_findings": int(metadata.get("suppressed_findings") or 0),
        "archive_path": metadata.get("archive_path"),
        "license_mode": license_context.get("license_mode"),
        "license_tier": license_context.get("license_tier"),
        "license_state": license_context.get("license_state"),
        "module_access": license_context.get("module_access"),
        "execution_context": license_context,
        "client_name": (metadata.get("engagement") or {}).get("client_name"),
        "project_name": (metadata.get("engagement") or {}).get("project_name"),
        "service_tags": (metadata.get("commercial") or {}).get("service_tags") or [],
        "archived": False,
    })


def register_bundle(bundle_path, registry_path=None):
    root = Path(bundle_path)
    metadata_path = root / "run_metadata" / "metadata.json"
    if not metadata_path.exists():
        raise ValueError(f"Cannot register bundle without metadata: {metadata_path}")

    metadata = _read_json(metadata_path)
    entry = _entry_from_metadata(root, metadata)
    if not entry.get("run_id"):
        raise ValueError("Cannot register bundle without scan_id/run_id.")

    registry = read_registry(registry_path)
    existing = {
        str(run.get("run_id")): run
        for run in registry.get("runs", [])
        if run.get("run_id")
    }
    previous = existing.get(str(entry["run_id"])) or {}
    if previous.get("archived"):
        entry["archived"] = previous.get("archived")
        entry["archived_at"] = previous.get("archived_at")
    existing[str(entry["run_id"])] = entry
    registry["runs"] = list(existing.values())
    path = write_registry(registry, registry_path)
    return entry, path


def list_runs(
    registry_path=None,
    review_state=None,
    preset=None,
    target=None,
    delivery_ready=None,
    include_archived=False,
):
    runs = list(read_registry(registry_path).get("runs") or [])
    filtered = []
    for run in runs:
        if run.get("archived") and not include_archived:
            continue
        if review_state and str(run.get("review_state") or "") != str(review_state):
            continue
        if preset and str(run.get("preset") or "") != str(preset):
            continue
        if target and str(target).lower() not in str(run.get("target") or "").lower():
            continue
        if delivery_ready is not None and bool(run.get("delivery_ready")) is not bool(delivery_ready):
            continue
        filtered.append(run)
    return filtered


def get_run(run_id, registry_path=None):
    for run in read_registry(registry_path).get("runs") or []:
        if str(run.get("run_id") or "") == str(run_id or ""):
            return run
    raise ValueError(f"Run not found in registry: {run_id}")


def export_registry(destination_path, registry_path=None, filters=None):
    filters = filters or {}
    runs = list_runs(registry_path=registry_path, **filters)
    payload = {
        "registry_schema_version": REGISTRY_SCHEMA_VERSION,
        "exported_at": _utc_now(),
        "runs": runs,
    }
    destination = Path(destination_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(_redact_sensitive(payload), indent=2), encoding="utf-8")
    return destination, len(runs)


def import_registry(source_path, registry_path=None):
    payload = _read_json(source_path)
    runs = payload.get("runs") if isinstance(payload, dict) else None
    if not isinstance(runs, list):
        raise ValueError("Imported registry file must contain a 'runs' list.")

    registry = read_registry(registry_path)
    existing = {
        str(run.get("run_id")): run
        for run in registry.get("runs", [])
        if run.get("run_id")
    }
    imported = 0
    for run in runs:
        if not isinstance(run, dict) or not run.get("run_id"):
            continue
        sanitized = _redact_sensitive(dict(run))
        sanitized["imported_at"] = _utc_now()
        existing[str(sanitized["run_id"])] = sanitized
        imported += 1

    registry["runs"] = list(existing.values())
    path = write_registry(registry, registry_path)
    return path, imported


def resolve_primary_artifact(run):
    path = run.get("primary_artifact_path") or ""
    return str(Path(path)) if path else ""


def generate_dashboard(output_path=None, registry_path=None, limit=50):
    destination = Path(output_path or DEFAULT_DASHBOARD_PATH)
    destination.parent.mkdir(parents=True, exist_ok=True)
    runs = list_runs(registry_path=registry_path, include_archived=False)[: int(limit or 50)]
    rows = []
    for run in runs:
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(run.get('timestamp') or ''))}</td>"
            f"<td>{html.escape(str(run.get('run_id') or ''))}</td>"
            f"<td>{html.escape(str(run.get('target') or ''))}</td>"
            f"<td>{html.escape(str(run.get('preset') or ''))}</td>"
            f"<td>{html.escape(str(run.get('review_state') or ''))}</td>"
            f"<td>{html.escape(str(run.get('delivery_ready')))}</td>"
            f"<td>{html.escape(str(run.get('validated_findings') or 0))}</td>"
            f"<td>{html.escape(str(run.get('primary_artifact') or ''))}</td>"
            "</tr>"
        )

    document = "\n".join([
        "<!doctype html>",
        "<html lang=\"en\">",
        "<head><meta charset=\"utf-8\"><title>SentinelHunter Run Index</title>",
        "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;}table{border-collapse:collapse;width:100%;}td,th{border:1px solid #ddd;padding:.5rem;text-align:left;}th{background:#f4f4f4;}</style>",
        "</head><body>",
        "<h1>SentinelHunter Run Index</h1>",
        f"<p>Generated at {html.escape(_utc_now())}. Showing {len(runs)} active runs.</p>",
        "<table><thead><tr><th>Timestamp</th><th>Run ID</th><th>Target</th><th>Preset</th><th>Review</th><th>Ready</th><th>Validated</th><th>Primary Artifact</th></tr></thead><tbody>",
        "\n".join(rows),
        "</tbody></table>",
        "</body></html>",
    ])
    destination.write_text(_redact_sensitive(document), encoding="utf-8")
    return destination, len(runs)


def cleanup_candidates(
    registry_path=None,
    older_than_days=None,
    review_state=None,
    delivery_ready=None,
    mark_archived=False,
):
    threshold = None
    if older_than_days is not None:
        threshold = datetime.utcnow() - timedelta(days=int(older_than_days))

    registry = read_registry(registry_path)
    candidates = []
    for run in registry.get("runs") or []:
        if run.get("archived"):
            continue
        if review_state and str(run.get("review_state") or "") != str(review_state):
            continue
        if delivery_ready is not None and bool(run.get("delivery_ready")) is not bool(delivery_ready):
            continue
        if threshold is not None:
            timestamp = _parse_timestamp(run.get("timestamp"))
            if timestamp is None or timestamp >= threshold:
                continue
        candidates.append(run)

    if mark_archived and candidates:
        candidate_ids = {str(run.get("run_id")) for run in candidates}
        for run in registry.get("runs") or []:
            if str(run.get("run_id")) in candidate_ids:
                run["archived"] = True
                run["archived_at"] = _utc_now()
        write_registry(registry, registry_path)

    return candidates


def load_product_profiles(path=None):
    profile_path = Path(path or DEFAULT_PRODUCT_PROFILES_PATH)
    requested_default = path in (None, "") or Path(str(path)) == DEFAULT_PRODUCT_PROFILES_PATH
    if not profile_path.exists() and requested_default:
        bundled_path = _bundled_default_path(DEFAULT_PRODUCT_PROFILES_PATH)
        if bundled_path:
            profile_path = bundled_path
    if not profile_path.exists():
        raise ValueError(f"Product profiles file not found: {profile_path}")
    payload = _read_json(profile_path)
    profiles = payload.get("profiles") if isinstance(payload, dict) else None
    if not isinstance(profiles, dict):
        raise ValueError("Product profiles file must contain a 'profiles' object.")
    return _redact_sensitive(profiles), profile_path


def resolve_product_profile(name, path=None):
    profiles, profile_path = load_product_profiles(path)
    profile_name = str(name or "").strip()
    if profile_name not in profiles:
        allowed = ", ".join(sorted(profiles))
        raise ValueError(f"Unknown product profile '{name}'. Supported profiles: {allowed}.")
    profile = dict(profiles[profile_name] or {})
    profile["name"] = profile_name
    return profile, profile_path


def copy_registry(registry_path=None, destination_path=None):
    source = _registry_path(registry_path)
    destination = Path(destination_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    return destination
