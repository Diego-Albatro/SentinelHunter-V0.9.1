from pathlib import Path
import json
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CHECKLIST = PROJECT_ROOT / "configs" / "pilot_handoff_checklist.example.json"
REQUIRED_REPORT_FIELDS = (
    "generated_at_utc",
    "generated_at_local",
    "timezone",
    "discovery_quality",
    "auth_quality",
    "report_confidence",
    "input_quality",
    "business_logic_quality",
    "client_ready",
    "client_ready_blockers",
    "quality_warnings",
    "validated_findings",
    "validated_auth_findings",
)
CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
SHARE_SAFETY_NOTES = (
    "inspect_existing_report_json_only",
    "do_not_package_logs_databases_cookies_tokens_or_raw_secrets",
    "do_not_scan_directories_recursively",
    "do_not_write_output_files",
    "gui_exe_build_dist_artifacts_excluded",
)


def _parse_args(argv):
    args = {"report": None, "checklist": str(DEFAULT_CHECKLIST), "pretty": False}
    tokens = list(argv or [])
    index = 0

    while index < len(tokens):
        token = tokens[index]
        if token == "--pretty":
            args["pretty"] = True
            index += 1
            continue
        if token in ("--report", "--checklist"):
            if index + 1 >= len(tokens):
                return None, f"missing_value_for_{token.lstrip('-')}"
            args[token.lstrip("-")] = tokens[index + 1]
            index += 2
            continue
        return None, f"unknown_argument_{token}"

    if not args["report"]:
        return None, "missing_report"
    return args, None


def _read_json(path_value):
    try:
        path = Path(path_value)
        return json.loads(path.read_text(encoding="utf-8")), None
    except Exception as exc:
        return None, str(exc)


def _write_json(payload, stdout, pretty=False):
    stdout.write(json.dumps(payload, indent=2 if pretty else None, sort_keys=True))
    stdout.write("\n")


def _field_missing(report, field_name):
    if field_name not in report:
        return True
    value = report.get(field_name)
    if value is None:
        return True
    if isinstance(value, str) and not value.strip():
        return True
    return False


def _truthy(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    return bool(value)


def _as_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if value in (None, ""):
        return []
    return [value]


def _confidence_rank(value):
    return CONFIDENCE_RANK.get(str(value or "").strip().lower(), 0)


def validate_handoff_report(report, checklist, report_path):
    report = dict(report or {})
    checklist = dict(checklist or {})
    required_fields = list(checklist.get("required_report_fields") or REQUIRED_REPORT_FIELDS)
    missing_fields = [field for field in required_fields if _field_missing(report, field)]
    client_ready = _truthy(report.get("client_ready"))
    report_confidence = str(report.get("report_confidence") or "").strip().lower()
    blockers = _as_list(report.get("client_ready_blockers"))
    warnings = _as_list(report.get("quality_warnings"))
    minimum_confidence = str(checklist.get("minimum_report_confidence_for_handoff") or "medium").strip().lower()

    result = {
        "status": "invalid",
        "report": str(report_path),
        "missing_fields": missing_fields,
        "client_ready": client_ready,
        "report_confidence": report_confidence,
        "client_ready_blockers": blockers,
        "quality_warnings": warnings,
        "share_safety_notes": list(SHARE_SAFETY_NOTES),
    }

    if missing_fields:
        return result

    if not client_ready:
        result["status"] = "internal_review"
        return result

    if report_confidence == "low":
        result["status"] = (
            "internal_only"
            if checklist.get("allow_low_confidence_internal_only", True)
            else "internal_review"
        )
        return result

    if _confidence_rank(report_confidence) >= _confidence_rank(minimum_confidence):
        result["status"] = "handoff_ready"
        return result

    result["status"] = "internal_review"
    return result


def exit_code_for_status(status):
    if status == "handoff_ready":
        return 0
    if status in {"internal_review", "internal_only"}:
        return 1
    return 2


def main(argv=None, stdout=None):
    output = stdout or sys.stdout
    args, error = _parse_args(sys.argv[1:] if argv is None else argv)
    pretty = bool(args.get("pretty")) if args else "--pretty" in list(argv or [])

    if error:
        payload = {
            "status": "invalid",
            "error": error,
            "missing_fields": [],
            "client_ready": False,
            "report_confidence": "",
            "client_ready_blockers": [],
            "quality_warnings": [],
            "share_safety_notes": list(SHARE_SAFETY_NOTES),
        }
        _write_json(payload, output, pretty=pretty)
        return 2

    report, report_error = _read_json(args["report"])
    if report_error:
        payload = {
            "status": "invalid",
            "report": args["report"],
            "error": f"report_json_error: {report_error}",
            "missing_fields": [],
            "client_ready": False,
            "report_confidence": "",
            "client_ready_blockers": [],
            "quality_warnings": [],
            "share_safety_notes": list(SHARE_SAFETY_NOTES),
        }
        _write_json(payload, output, pretty=args["pretty"])
        return 2

    checklist, checklist_error = _read_json(args["checklist"])
    if checklist_error:
        payload = {
            "status": "invalid",
            "report": args["report"],
            "error": f"checklist_json_error: {checklist_error}",
            "missing_fields": [],
            "client_ready": False,
            "report_confidence": "",
            "client_ready_blockers": [],
            "quality_warnings": [],
            "share_safety_notes": list(SHARE_SAFETY_NOTES),
        }
        _write_json(payload, output, pretty=args["pretty"])
        return 2

    payload = validate_handoff_report(report, checklist, args["report"])
    _write_json(payload, output, pretty=args["pretty"])
    return exit_code_for_status(payload.get("status"))


if __name__ == "__main__":
    raise SystemExit(main())
