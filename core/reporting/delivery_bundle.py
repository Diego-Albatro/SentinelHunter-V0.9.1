import json
import re
import hashlib
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


BUNDLE_SCHEMA_VERSION = "1.0"
REVIEW_STATES = {"internal_review", "approved_for_client", "on_hold"}
DEFAULT_REVIEW_STATE = "internal_review"
SENSITIVE_KEY_MARKERS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "session",
    "api_key",
    "apikey",
    "license_key",
    "raw_key",
    "password",
    "credential",
)
SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"((?:access_token|refresh_token|id_token|session|jwt|api_key|apikey|token|secret|password)=)([^\s&<>'\"]+)",
    re.IGNORECASE,
)


def _safe_dict(value):
    return value if isinstance(value, dict) else {}


def _utc_now():
    return datetime.utcnow().isoformat() + "Z"


def _safe_scan_id(scan_id):
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "-", str(scan_id or "scan")).strip("-")
    return cleaned or "scan"


def _has_sensitive_key(key):
    key_text = str(key or "").lower()
    return any(marker in key_text for marker in SENSITIVE_KEY_MARKERS)


def _redact_url(value):
    text = str(value or "")
    if "?" not in text:
        return text

    try:
        split = urlsplit(text)
        pairs = []
        changed = False
        for key, item_value in parse_qsl(split.query, keep_blank_values=True):
            if _has_sensitive_key(key):
                pairs.append((key, "<REDACTED>"))
                changed = True
            else:
                pairs.append((key, item_value))
        if changed:
            return urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs), split.fragment))
    except Exception:
        pass

    return text


def _redact_text(value, key_name=""):
    text = str(value or "")
    if text.strip() in ("<USER_A_TOKEN>", "<USER_B_TOKEN>", "<REDACTED>"):
        return text
    if _has_sensitive_key(key_name):
        return "<REDACTED>"

    redacted_lines = []
    for line in text.splitlines():
        lower_line = line.lower()
        stripped = line.strip()
        if "authorization:" in lower_line and "bearer" in lower_line:
            redacted_lines.append("Authorization: Bearer <REDACTED>")
        elif stripped.lower().startswith("cookie:"):
            redacted_lines.append("Cookie: <REDACTED>")
        elif any(marker in lower_line for marker in ("access_token=", "refresh_token=", "id_token=", "session=", "jwt=", "api_key=", "apikey=")):
            redacted_lines.append(SENSITIVE_ASSIGNMENT_RE.sub(r"\1<REDACTED>", line))
        elif len(stripped) > 80 and any(marker in lower_line for marker in ("eyj", "bearer ", " token", "secret")):
            redacted_lines.append("<REDACTED>")
        else:
            redacted_lines.append(SENSITIVE_ASSIGNMENT_RE.sub(r"\1<REDACTED>", _redact_url(line)))
    return "\n".join(redacted_lines)


def _redact_sensitive(value, key_name=""):
    if isinstance(value, dict):
        return {
            str(key): _redact_sensitive(item_value, key)
            for key, item_value in value.items()
        }
    if isinstance(value, list):
        return [_redact_sensitive(item_value, key_name) for item_value in value]
    if isinstance(value, tuple):
        return [_redact_sensitive(item_value, key_name) for item_value in value]
    if isinstance(value, str):
        return _redact_text(value, key_name)
    return value


def _write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(_redact_sensitive(payload), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def _read_json(path):
    with Path(path).open("r", encoding="utf-8-sig") as handle:
        return json.load(handle)


def _service_tags(value):
    if isinstance(value, str):
        return [
            item.strip()
            for item in value.split(",")
            if item.strip()
        ]
    if isinstance(value, (list, tuple, set)):
        return [
            str(item).strip()
            for item in value
            if str(item or "").strip()
        ]
    return []


def _normalize_review_state(value):
    state = str(value or DEFAULT_REVIEW_STATE).strip().lower().replace("-", "_")
    if state not in REVIEW_STATES:
        allowed = ", ".join(sorted(REVIEW_STATES))
        raise ValueError(f"Invalid review state '{value}'. Supported states: {allowed}.")
    return state


def load_engagement_manifest(path):
    manifest_path = Path(str(path or "")).expanduser().resolve()
    if not manifest_path.exists():
        raise ValueError(f"Engagement manifest not found: {manifest_path}")
    if manifest_path.suffix.lower() != ".json":
        raise ValueError("Engagement manifest support currently accepts JSON files only.")

    try:
        raw_manifest = _read_json(manifest_path)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid engagement manifest JSON: {exc}") from exc

    manifest = raw_manifest.get("engagement", raw_manifest) if isinstance(raw_manifest, dict) else None
    if not isinstance(manifest, dict):
        raise ValueError("Engagement manifest must contain a JSON object.")

    if not (manifest.get("target") or manifest.get("url")):
        raise ValueError("Engagement manifest requires 'target' or 'url'.")

    if manifest.get("authorization_acknowledged") is not True:
        raise ValueError("Engagement manifest requires authorization_acknowledged=true.")

    if manifest.get("review_state"):
        manifest["review_state"] = _normalize_review_state(manifest.get("review_state"))
    elif manifest.get("delivery_classification"):
        manifest["review_state"] = _normalize_review_state(manifest.get("delivery_classification"))
    else:
        manifest["review_state"] = DEFAULT_REVIEW_STATE

    sanitized = _redact_sensitive(manifest)
    return sanitized, manifest_path


def _copy_sanitized_report(source_path, destination_path):
    source = Path(source_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)

    if source.suffix.lower() == ".json":
        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
        except Exception:
            payload = {"raw_report": source.read_text(encoding="utf-8", errors="replace")}
        _write_json(destination_path, payload)
        return

    text = source.read_text(encoding="utf-8", errors="replace")
    destination_path.write_text(_redact_text(text), encoding="utf-8")


def _file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _build_checksum_manifest(bundle_root):
    bundle_path = Path(bundle_root)
    checksums = {}
    for path in sorted(bundle_path.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(bundle_path).as_posix()
        if rel_path in ("run_metadata/checksums.json", "run_metadata/metadata.json"):
            continue
        if rel_path.endswith(".zip"):
            continue
        checksums[rel_path] = _file_sha256(path)
    return {
        "algorithm": "sha256",
        "generated_at": _utc_now(),
        "files": checksums,
    }


def _verify_checksum_manifest(bundle_root, checksum_manifest):
    bundle_path = Path(bundle_root)
    files = _safe_dict(checksum_manifest.get("files"))
    verified = True
    mismatches = []
    missing = []

    for rel_path, expected_hash in files.items():
        path = bundle_path / rel_path
        if not path.exists():
            verified = False
            missing.append(rel_path)
            continue
        actual_hash = _file_sha256(path)
        if actual_hash != expected_hash:
            verified = False
            mismatches.append(rel_path)

    return {
        "verified": verified,
        "files_checked": len(files),
        "missing": missing,
        "mismatches": mismatches,
    }


def _create_zip_archive(bundle_root):
    bundle_path = Path(bundle_root)
    zip_path = bundle_path.with_suffix(".zip")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(bundle_path.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(bundle_path.parent).as_posix())
    return zip_path


def _load_report_payload(report_paths):
    json_report = report_paths.get("json") if isinstance(report_paths, dict) else None
    if not json_report:
        raise ValueError("Delivery bundle generation requires a JSON report path.")

    report_path = Path(json_report)
    if not report_path.exists():
        raise ValueError(f"JSON report not found for delivery bundle: {report_path}")

    return json.loads(report_path.read_text(encoding="utf-8"))


def _finding_endpoint(finding):
    return (
        finding.get("affected_url")
        or finding.get("endpoint")
        or finding.get("url")
        or _safe_dict(finding.get("evidence_summary")).get("affected_endpoint")
        or ""
    )


def _build_evidence_index(findings):
    evidence_index = []
    auth_evidence = []

    for finding in sorted(findings or [], key=lambda item: int(item.get("index") or 0)):
        evidence_summary = _safe_dict(finding.get("evidence_summary"))
        evidence_item = {
            "index": finding.get("index"),
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "type": finding.get("vuln_type") or finding.get("type"),
            "affected_endpoint": _finding_endpoint(finding),
            "parameter": finding.get("parameter") or finding.get("location"),
            "validation_status": evidence_summary.get("validation_status"),
            "validation_reason": evidence_summary.get("validation_reason"),
            "request_context": evidence_summary.get("request_context"),
            "response_delta": {
                "status_user_a": evidence_summary.get("status_user_a"),
                "status_user_b": evidence_summary.get("status_user_b"),
                "user_a_length": evidence_summary.get("user_a_length"),
                "user_b_length": evidence_summary.get("user_b_length"),
                "length_delta": evidence_summary.get("length_delta"),
                "similarity": evidence_summary.get("similarity"),
            },
        }
        evidence_item["response_delta"] = {
            key: value
            for key, value in evidence_item["response_delta"].items()
            if value not in (None, "")
        }
        evidence_index.append(evidence_item)

        finding_type = str(evidence_item.get("type") or "").lower()
        title = str(evidence_item.get("title") or "").lower()
        if finding_type in ("auth_diff", "idor", "broken_access_control", "confirmed_bola_candidate") or "bola" in title:
            auth_item = dict(evidence_item)
            auth_item["auth_context_relationship"] = evidence_summary.get("auth_context_relationship")
            auth_item["auth_context_validation"] = evidence_summary.get("auth_context_validation")
            auth_evidence.append(auth_item)

    return evidence_index, auth_evidence


def _build_findings_summary(findings):
    return [
        {
            "index": finding.get("index"),
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "type": finding.get("vuln_type") or finding.get("type"),
            "affected_endpoint": _finding_endpoint(finding),
            "validation_status": _safe_dict(finding.get("evidence_summary")).get("validation_status"),
            "validation_reason": _safe_dict(finding.get("evidence_summary")).get("validation_reason"),
        }
        for finding in sorted(findings or [], key=lambda item: int(item.get("index") or 0))
    ]


def _is_auth_delivery_context(execution_context):
    context = _safe_dict(execution_context)
    if bool(context.get("bounty_mode")):
        return True
    if context.get("auth_diff_contexts") or context.get("auth_diff_compared_endpoints"):
        return True
    text = json.dumps(context, sort_keys=True).lower() if context else ""
    return any(token in text for token in ("auth_diff", "bola", "idor"))


def _resolve_delivery_ready(summary, execution_context=None):
    summary = _safe_dict(summary)
    validated_findings = int(summary.get("validated_findings") or 0)
    validated_auth_findings = int(summary.get("validated_auth_findings") or 0)
    if validated_findings <= 0:
        return False
    if _is_auth_delivery_context(execution_context) and validated_auth_findings <= 0:
        return False
    return bool(summary.get("delivery_ready"))


def _engagement_info(engagement_manifest, target, preset, review_state, pricing_tier, service_tags):
    manifest = _safe_dict(engagement_manifest)
    return {
        "client_name": manifest.get("client_name") or manifest.get("client") or "",
        "project_name": manifest.get("project_name") or manifest.get("project") or "",
        "engagement_name": manifest.get("engagement_name") or manifest.get("name") or "",
        "operator": manifest.get("operator") or manifest.get("operator_name") or "",
        "scope_notes": manifest.get("scope_notes") or manifest.get("scope") or "",
        "report_destination": manifest.get("report_destination") or manifest.get("delivery_destination") or "",
        "authorization_acknowledged": bool(manifest.get("authorization_acknowledged")),
        "workflow_preset": manifest.get("preset") or manifest.get("engagement_preset") or preset,
        "delivery_classification": review_state,
        "pricing_tier": manifest.get("pricing_tier") or pricing_tier or "",
        "service_tags": _service_tags(manifest.get("service_tags") or manifest.get("tags") or service_tags),
        "target": _redact_url(manifest.get("target") or manifest.get("url") or target or ""),
    }


def _build_executive_summary_text(metadata):
    summary = _safe_dict(metadata.get("summary"))
    engagement = _safe_dict(metadata.get("engagement"))
    return "\n".join([
        "# Executive Summary",
        "",
        f"Engagement: {engagement.get('engagement_name') or metadata.get('scan_id')}",
        f"Client / project: {engagement.get('client_name') or '-'} / {engagement.get('project_name') or '-'}",
        f"Target: {metadata.get('target')}",
        f"Review state: {metadata.get('review_state')}",
        "",
        "SentinelHunter completed an authorized API security validation run focused on access-control and reportable web/API findings.",
        f"The run produced {summary.get('total', 0)} reportable findings, including {metadata.get('validated_auth_findings', 0)} validated auth/access-control findings.",
        "The included report and evidence summaries should be reviewed before external delivery unless the review state is `approved_for_client`.",
        "",
    ])


def _build_technical_summary_text(metadata, findings_summary):
    lines = [
        "# Technical Findings Summary",
        "",
        f"Scan ID: {metadata.get('scan_id')}",
        f"Preset: {metadata.get('preset') or 'none'}",
        f"Safe mode: {metadata.get('safe_mode')}",
        f"Primary artifact: {metadata.get('primary_artifact')}",
        "",
    ]
    for item in findings_summary:
        lines.extend([
            f"## Finding {item.get('index')}: {item.get('title')}",
            f"- Severity: {item.get('severity')}",
            f"- Type: {item.get('type')}",
            f"- Endpoint: {item.get('affected_endpoint')}",
            f"- Validation: {item.get('validation_status') or 'not recorded'}",
            f"- Reason: {item.get('validation_reason') or 'not recorded'}",
            "",
        ])
    return "\n".join(lines)


def _build_runbook_text(metadata):
    engagement = _safe_dict(metadata.get("engagement"))
    approved = metadata.get("review_state") == "approved_for_client"
    return "\n".join([
        "# Service Runbook Checklist",
        "",
        "## Pre-Run",
        "",
        f"- Authorization acknowledged: {engagement.get('authorization_acknowledged')}",
        f"- Scope confirmed: {bool(engagement.get('scope_notes'))}",
        f"- Preset confirmed: {metadata.get('preset') or 'none'}",
        f"- Safe mode active: {metadata.get('safe_mode')}",
        "",
        "## Review",
        "",
        "- Open the HTML report first when present.",
        "- Confirm target and scope match the engagement manifest.",
        "- Review auth evidence summaries for validated User A/User B differences.",
        "- Confirm no bearer tokens, cookies, or client secrets appear in deliverable files.",
        "",
        "## Handoff",
        "",
        f"- Review state is approved for client: {approved}",
        "- Send only the sanitized bundle or approved archive.",
        "- Keep raw auth files and local logs out of the client package.",
        "",
    ])


def _build_operator_summary_text(metadata, report_paths):
    primary_report = report_paths.get("html") or report_paths.get("json") or "reports/"
    execution_context = _safe_dict(metadata.get("execution_context"))
    return "\n".join([
        "# SentinelHunter Delivery Bundle",
        "",
        f"- Scan ID: {metadata.get('scan_id')}",
        f"- Target: {metadata.get('target')}",
        f"- Preset: {metadata.get('preset') or 'none'}",
        f"- Review state: {metadata.get('review_state')}",
        f"- Client / project: {metadata.get('engagement', {}).get('client_name') or '-'} / {metadata.get('engagement', {}).get('project_name') or '-'}",
        f"- Mode: {metadata.get('mode')}",
        f"- Real-target-safe mode: {metadata.get('safe_mode')}",
        f"- Crawl enabled: {metadata.get('crawl_enabled')}",
        f"- License mode: {execution_context.get('license_mode') or '-'}",
        f"- License tier: {execution_context.get('license_tier') or '-'}",
        f"- Module access: {execution_context.get('module_access') or '-'}",
        f"- Total findings: {metadata.get('summary', {}).get('total', 0)}",
        f"- Validated findings: {metadata.get('validated_findings', 0)}",
        f"- Validated auth findings: {metadata.get('validated_auth_findings', 0)}",
        f"- Suppressed findings: {metadata.get('suppressed_findings', 0)}",
        f"- Delivery ready: {metadata.get('delivery_ready')}",
        f"- Primary review artifact: {primary_report}",
        f"- Portable archive: {metadata.get('archive_path') or '-'}",
        "",
        "Review `reports/` first, then use `evidence/` for concise proof-point summaries.",
        "Auth material, cookies, bearer tokens, and secret-like values are redacted from this bundle.",
        "License context is limited to sanitized mode/tier/state metadata and never includes raw license keys.",
        "",
    ])


def _build_readme_text(metadata):
    return "\n".join([
        "# SentinelHunter Service Delivery Bundle",
        "",
        "This bundle packages the client-review artifacts for one SentinelHunter scan.",
        "",
        "## Contents",
        "",
        "- `reports/`: sanitized JSON/HTML report artifacts.",
        "- `evidence/`: concise validated finding and auth-diff evidence indexes.",
        "- `summaries/`: operator-readable handoff and findings summaries.",
        "- `run_metadata/`: machine-readable run metadata.",
        "- `handoff/`: client handoff marker and primary artifact pointer.",
        "",
        "## Primary Artifact",
        "",
        "Open the HTML report when present. Use the JSON report for automation or archival review.",
        "",
        "## Run Snapshot",
        "",
        f"- Scan ID: {metadata.get('scan_id')}",
        f"- Target: {metadata.get('target')}",
        f"- Preset: {metadata.get('preset') or 'none'}",
        f"- Review state: {metadata.get('review_state')}",
        f"- Delivery ready: {metadata.get('delivery_ready')}",
        f"- License mode: {_safe_dict(metadata.get('execution_context')).get('license_mode') or '-'}",
        "",
        "Do not add raw credentials, cookies, bearer tokens, or unsanitized traffic captures to this bundle.",
        "",
    ])


def create_delivery_bundle(
    bundle_dir,
    scan_id,
    target,
    mode,
    report_paths,
    preset=None,
    safe_mode=False,
    crawl_enabled=True,
    suppressed_count=0,
    engagement_manifest=None,
    review_state=None,
    pricing_tier=None,
    service_tags=None,
    export_zip=False,
    execution_context=None,
):
    report_payload = _load_report_payload(report_paths)
    sanitized_payload = _redact_sensitive(report_payload)
    summary = _safe_dict(sanitized_payload.get("summary"))
    findings = list(sanitized_payload.get("findings") or [])
    safe_scan_id = _safe_scan_id(scan_id or sanitized_payload.get("scan_id"))
    bundle_root = Path(bundle_dir or "delivery_bundles") / f"sentinelhunter_{safe_scan_id}"

    reports_dir = bundle_root / "reports"
    evidence_dir = bundle_root / "evidence"
    summaries_dir = bundle_root / "summaries"
    metadata_dir = bundle_root / "run_metadata"
    handoff_dir = bundle_root / "handoff"

    for directory in (reports_dir, evidence_dir, summaries_dir, metadata_dir, handoff_dir):
        directory.mkdir(parents=True, exist_ok=True)

    bundled_reports = {}
    for report_type, source_path in sorted(dict(report_paths or {}).items()):
        if not source_path:
            continue
        source = Path(source_path)
        if not source.exists():
            continue
        destination = reports_dir / source.name
        _copy_sanitized_report(source, destination)
        bundled_reports[report_type] = str(destination.relative_to(bundle_root))

    evidence_index, auth_evidence = _build_evidence_index(findings)
    findings_summary = _build_findings_summary(findings)
    resolved_review_state = _normalize_review_state(
        review_state
        or _safe_dict(engagement_manifest).get("review_state")
        or _safe_dict(engagement_manifest).get("delivery_classification")
        or DEFAULT_REVIEW_STATE
    )
    engagement = _engagement_info(
        engagement_manifest,
        target or sanitized_payload.get("target"),
        preset,
        resolved_review_state,
        pricing_tier,
        service_tags,
    )

    _write_json(evidence_dir / "evidence_index.json", evidence_index)
    _write_json(evidence_dir / "auth_diff_evidence.json", auth_evidence)
    _write_json(summaries_dir / "findings_summary.json", findings_summary)

    execution_context = _redact_sensitive(
        _safe_dict(execution_context) or _safe_dict(sanitized_payload.get("execution_context"))
    )
    summary = dict(summary)
    summary["delivery_ready"] = _resolve_delivery_ready(summary, execution_context)

    metadata = {
        "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
        "created_at": _utc_now(),
        "scan_id": safe_scan_id,
        "target": _redact_url(target or sanitized_payload.get("target") or ""),
        "engagement": engagement,
        "preset": preset,
        "mode": mode or sanitized_payload.get("mode"),
        "safe_mode": bool(safe_mode),
        "crawl_enabled": bool(crawl_enabled),
        "review_state": resolved_review_state,
        "client_approved": resolved_review_state == "approved_for_client" and bool(summary.get("delivery_ready")),
        "validated_findings": int(summary.get("validated_findings") or 0),
        "validated_auth_findings": int(summary.get("validated_auth_findings") or 0),
        "suppressed_findings": int(suppressed_count or 0),
        "delivery_ready": bool(summary.get("delivery_ready")),
        "summary": summary,
        "reports": bundled_reports,
        "evidence": {
            "evidence_index": "evidence/evidence_index.json",
            "auth_diff_evidence": "evidence/auth_diff_evidence.json",
        },
        "summaries": {
            "operator_summary": "summaries/operator_summary.md",
            "findings_summary": "summaries/findings_summary.json",
            "executive_summary": "summaries/executive_summary.md",
            "technical_summary": "summaries/technical_summary.md",
            "service_runbook": "summaries/service_runbook.md",
        },
        "commercial": {
            "pricing_tier": engagement.get("pricing_tier"),
            "service_tags": engagement.get("service_tags"),
        },
        "primary_artifact": bundled_reports.get("html") or bundled_reports.get("json"),
        "handoff": {
            "handoff_note": "handoff/HANDOFF.md",
            "primary_artifact_marker": "handoff/PRIMARY_ARTIFACT.txt",
            "deliverable_manifest": "run_metadata/deliverable_manifest.json",
        },
        "handoff_ready": bool(bundled_reports.get("json")) and bool(summary.get("delivery_ready")),
    }
    if execution_context:
        metadata["execution_context"] = execution_context
        metadata["bounty_mode"] = bool(execution_context.get("bounty_mode"))

    metadata["delivery_ready"] = bool(metadata["delivery_ready"]) and resolved_review_state != "on_hold"
    metadata["client_approved"] = bool(metadata["client_approved"]) and metadata["delivery_ready"]
    metadata["handoff_ready"] = bool(metadata["handoff_ready"]) and metadata["delivery_ready"]
    metadata["summary"]["delivery_ready"] = metadata["delivery_ready"]

    _write_json(metadata_dir / "metadata.json", metadata)
    _write_json(metadata_dir / "service_metadata.json", {
        "scan_id": safe_scan_id,
        "engagement": engagement,
        "review_state": resolved_review_state,
        "pricing_tier": engagement.get("pricing_tier"),
        "service_tags": engagement.get("service_tags"),
        "execution_context": metadata.get("execution_context"),
    })
    _write_json(metadata_dir / "deliverable_manifest.json", {
        "scan_id": safe_scan_id,
        "review_state": resolved_review_state,
        "client_approved": metadata["client_approved"],
        "primary_artifact": metadata["primary_artifact"],
        "reports": bundled_reports,
        "summaries": metadata["summaries"],
        "evidence": metadata["evidence"],
        "execution_context": metadata.get("execution_context"),
    })
    (summaries_dir / "operator_summary.md").write_text(
        _redact_text(_build_operator_summary_text(metadata, bundled_reports)),
        encoding="utf-8",
    )
    (summaries_dir / "executive_summary.md").write_text(
        _redact_text(_build_executive_summary_text(metadata)),
        encoding="utf-8",
    )
    (summaries_dir / "technical_summary.md").write_text(
        _redact_text(_build_technical_summary_text(metadata, findings_summary)),
        encoding="utf-8",
    )
    (summaries_dir / "service_runbook.md").write_text(
        _redact_text(_build_runbook_text(metadata)),
        encoding="utf-8",
    )
    (handoff_dir / "PRIMARY_ARTIFACT.txt").write_text(
        str(metadata.get("primary_artifact") or ""),
        encoding="utf-8",
    )
    (handoff_dir / "HANDOFF.md").write_text(
        _redact_text("\n".join([
            "# Client Handoff Note",
            "",
            f"Review state: {resolved_review_state}",
            f"Primary artifact: {metadata.get('primary_artifact')}",
            f"Client approved: {metadata.get('client_approved')}",
            "",
            "Do not send this bundle externally unless review_state is `approved_for_client`.",
            "",
        ])),
        encoding="utf-8",
    )
    (bundle_root / "README.md").write_text(
        _redact_text(_build_readme_text(metadata)),
        encoding="utf-8",
    )

    checksum_manifest = _build_checksum_manifest(bundle_root)
    _write_json(metadata_dir / "checksums.json", checksum_manifest)
    metadata["integrity"] = {
        "checksum_manifest": "run_metadata/checksums.json",
        "algorithm": "sha256",
        "file_count": len(checksum_manifest.get("files") or {}),
    }
    archive_path = None
    if export_zip:
        archive_path = _create_zip_archive(bundle_root)
        metadata["archive_path"] = str(archive_path)
    _write_json(metadata_dir / "metadata.json", metadata)

    return {
        "bundle_path": str(bundle_root),
        "metadata_path": str(metadata_dir / "metadata.json"),
        "operator_summary_path": str(summaries_dir / "operator_summary.md"),
        "primary_report_path": str(
            bundle_root / (bundled_reports.get("html") or bundled_reports.get("json") or "reports")
        ),
        "delivery_ready": metadata["delivery_ready"],
        "review_state": metadata["review_state"],
        "archive_path": str(archive_path) if archive_path else None,
        "validated_findings": metadata["validated_findings"],
        "validated_auth_findings": metadata["validated_auth_findings"],
    }


def inspect_delivery_bundle(bundle_path):
    root = Path(bundle_path)
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Delivery bundle not found: {root}")

    metadata_path = root / "run_metadata" / "metadata.json"
    if not metadata_path.exists():
        raise ValueError(f"Delivery bundle metadata not found: {metadata_path}")

    metadata = _redact_sensitive(_read_json(metadata_path))
    checksum_path = root / "run_metadata" / "checksums.json"
    integrity = {
        "verified": False,
        "files_checked": 0,
        "missing": [],
        "mismatches": [],
    }
    if checksum_path.exists():
        integrity = _verify_checksum_manifest(root, _read_json(checksum_path))

    return {
        "bundle_path": str(root),
        "scan_id": metadata.get("scan_id"),
        "target": metadata.get("target"),
        "preset": metadata.get("preset"),
        "review_state": metadata.get("review_state"),
        "delivery_ready": metadata.get("delivery_ready"),
        "handoff_ready": metadata.get("handoff_ready"),
        "primary_artifact": metadata.get("primary_artifact"),
        "validated_findings": metadata.get("validated_findings"),
        "validated_auth_findings": metadata.get("validated_auth_findings"),
        "suppressed_findings": metadata.get("suppressed_findings"),
        "integrity": integrity,
        "archive_path": metadata.get("archive_path"),
    }
