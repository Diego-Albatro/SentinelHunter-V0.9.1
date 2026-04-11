import argparse
import hashlib
import json
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path


SENSITIVE_KEY_MARKERS = (
    "authorization",
    "token",
    "cookie",
    "secret",
    "password",
    "api_key",
    "apikey",
)


def _json_safe(value):
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}

    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]

    if isinstance(value, (str, int, float, bool)) or value is None:
        return value

    return str(value)


def _redact(value, key_name=""):
    key_text = str(key_name or "").lower()

    if any(marker in key_text for marker in SENSITIVE_KEY_MARKERS):
        if value in ({}, [], "", None):
            return value
        return "<redacted>"

    if isinstance(value, dict):
        return {str(key): _redact(item, key) for key, item in value.items()}

    if isinstance(value, list):
        return [_redact(item, key_name) for item in value]

    if isinstance(value, str) and "Bearer " in value:
        return value.replace(value.split("Bearer ", 1)[1], "<redacted>")

    return value


def _sha256(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def _load_json(path):
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _write_json(path, payload):
    Path(path).write_text(
        json.dumps(_json_safe(payload), indent=2, ensure_ascii=False),
        encoding="utf-8"
    )


def _safe_bundle_name(scan_id):
    normalized = "".join(
        char if char.isalnum() or char in ("-", "_") else "-"
        for char in str(scan_id or "scan").strip()
    ).strip("-")

    return normalized or "scan"


def _copy_if_exists(source, destination):
    source_path = Path(source)

    if not source_path.exists():
        return None

    destination_path = Path(destination)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_path, destination_path)
    return destination_path


def build_bundle(report_json, out_dir="bundles", config=None, make_zip=False):
    report_json_path = Path(report_json).expanduser().resolve()

    if not report_json_path.exists():
        raise FileNotFoundError(f"Report JSON not found: {report_json_path}")

    report_payload = _load_json(report_json_path)
    scan_id = str(report_payload.get("scan_id") or report_json_path.stem.replace("report_", ""))
    bundle_dir = Path(out_dir).expanduser().resolve() / f"session_{_safe_bundle_name(scan_id)}"
    reports_dir = bundle_dir / "reports"
    metadata_dir = bundle_dir / "metadata"
    findings_dir = bundle_dir / "findings"

    bundle_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)
    findings_dir.mkdir(parents=True, exist_ok=True)

    copied_json = _copy_if_exists(report_json_path, reports_dir / report_json_path.name)
    report_html_path = report_json_path.with_suffix(".html")
    copied_html = _copy_if_exists(report_html_path, reports_dir / report_html_path.name)

    findings = list(report_payload.get("findings") or [])
    summary = dict(report_payload.get("summary") or {})
    scan_metadata = {
        "scan_id": scan_id,
        "target": report_payload.get("target"),
        "mode": report_payload.get("mode"),
        "generated_at": report_payload.get("generated_at"),
        "finding_count": len(findings),
        "summary": summary,
    }

    _write_json(metadata_dir / "scan_metadata.json", scan_metadata)
    _write_json(findings_dir / "findings.json", findings)

    sanitized_config_path = None
    if config:
        config_path = Path(config).expanduser().resolve()
        config_payload = _load_json(config_path)
        sanitized_config_path = metadata_dir / "effective_config.redacted.json"
        _write_json(sanitized_config_path, _redact(config_payload))

    files = {}
    for label, path in (
        ("json_report", copied_json),
        ("html_report", copied_html),
        ("scan_metadata", metadata_dir / "scan_metadata.json"),
        ("findings", findings_dir / "findings.json"),
        ("effective_config", sanitized_config_path),
    ):
        if path and Path(path).exists():
            relative_path = Path(path).relative_to(bundle_dir).as_posix()
            files[label] = {
                "path": relative_path,
                "sha256": _sha256(path),
            }

    manifest = {
        "bundle_schema": "sentinelhunter.session_bundle.v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scan": scan_metadata,
        "source_report": str(report_json_path),
        "files": files,
        "redaction": {
            "config_secrets_redacted": bool(config),
            "report_files_copied_as_generated": True,
        },
    }
    _write_json(bundle_dir / "manifest.json", manifest)

    readme = (
        "# SentinelHunter Scan Session Bundle\n\n"
        f"- Scan ID: `{scan_id}`\n"
        f"- Target: `{scan_metadata.get('target')}`\n"
        f"- Mode: `{scan_metadata.get('mode')}`\n"
        f"- Findings: `{len(findings)}`\n\n"
        "## Contents\n\n"
        "- `manifest.json`: bundle index, hashes, and scan metadata.\n"
        "- `reports/`: generated JSON and HTML reports.\n"
        "- `findings/findings.json`: extracted findings list for review workflows.\n"
        "- `metadata/scan_metadata.json`: reproducibility metadata.\n"
        "- `metadata/effective_config.redacted.json`: sanitized config when provided.\n\n"
        "Do not add real bearer tokens or client secrets to this bundle before sharing.\n"
    )
    (bundle_dir / "README.md").write_text(readme, encoding="utf-8")

    archive_path = None
    if make_zip:
        archive_path = bundle_dir.with_suffix(".zip")
        if archive_path.exists():
            archive_path.unlink()

        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(bundle_dir.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(bundle_dir.parent))

    return bundle_dir, archive_path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Package SentinelHunter reports and metadata into a reproducible scan session bundle."
    )
    parser.add_argument(
        "--report-json",
        required=True,
        help="Path to a generated SentinelHunter JSON report"
    )
    parser.add_argument(
        "--out-dir",
        default="bundles",
        help="Directory where the session bundle folder will be created (default: bundles)"
    )
    parser.add_argument(
        "--config",
        help="Optional scan config JSON to include as redacted reproducibility metadata"
    )
    parser.add_argument(
        "--zip",
        action="store_true",
        help="Also create a .zip archive next to the bundle directory"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    bundle_dir, archive_path = build_bundle(
        report_json=args.report_json,
        out_dir=args.out_dir,
        config=args.config,
        make_zip=args.zip
    )

    print(f"[Bundle] Session bundle created: {bundle_dir}")
    if archive_path:
        print(f"[Bundle] Archive created: {archive_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
