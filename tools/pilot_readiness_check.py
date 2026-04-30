import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


PROJECT_ROOT = Path(__file__).resolve().parents[1]
RELEASE_SMOKE_SCRIPT = PROJECT_ROOT / "tools" / "release_smoke_check.py"
BUSINESS_LOGIC_DRY_RUN_SCRIPT = PROJECT_ROOT / "tools" / "business_logic_dry_run.py"
BUSINESS_LOGIC_MANIFEST = PROJECT_ROOT / "configs" / "business_logic" / "coupon_reuse_manifest.example.json"
BUSINESS_LOGIC_EVIDENCE = PROJECT_ROOT / "configs" / "business_logic" / "coupon_reuse_evidence_confirmed.example.json"
LOCAL_JUICESHOP_URL = "http://localhost:3000"
LOCAL_SCAN_ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
DEFAULT_CHECK_LABELS = (
    "release_smoke_check",
    "business_logic_dry_run_confirmed",
)
REQUIRED_REPORT_FIELDS = (
    "discovery_quality",
    "auth_quality",
    "report_confidence",
    "input_quality",
    "business_logic_quality",
    "client_ready_blockers",
    "generated_at_utc",
    "generated_at_local",
    "timezone",
)


@dataclass
class PilotCheckResult:
    label: str
    passed: bool
    details: str = ""


def is_allowed_local_scan_target(url):
    parsed = urlparse(str(url or ""))
    return parsed.scheme in {"http", "https"} and parsed.hostname in LOCAL_SCAN_ALLOWED_HOSTS


def _run_command(command):
    return subprocess.run(
        list(command),
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
    )


def run_release_smoke_check(python_executable=None):
    python_executable = python_executable or sys.executable
    completed = _run_command((python_executable, str(RELEASE_SMOKE_SCRIPT)))
    if completed.returncode == 0:
        return PilotCheckResult("release_smoke_check", True)
    return PilotCheckResult(
        "release_smoke_check",
        False,
        (completed.stdout + "\n" + completed.stderr).strip(),
    )


def run_business_logic_dry_run_check(python_executable=None):
    python_executable = python_executable or sys.executable
    completed = _run_command((
        python_executable,
        str(BUSINESS_LOGIC_DRY_RUN_SCRIPT),
        "--manifest",
        str(BUSINESS_LOGIC_MANIFEST),
        "--evidence",
        str(BUSINESS_LOGIC_EVIDENCE),
    ))
    details = (completed.stdout + "\n" + completed.stderr).strip()
    if completed.returncode != 0:
        return PilotCheckResult("business_logic_dry_run_confirmed", False, details)

    try:
        payload = json.loads(completed.stdout)
    except Exception as exc:
        return PilotCheckResult("business_logic_dry_run_confirmed", False, f"invalid JSON output: {exc}")

    finding = payload.get("finding") if isinstance(payload, dict) else None
    if (
        payload.get("status") == "confirmed"
        and isinstance(finding, dict)
        and finding.get("vuln_type") == "business_logic_bug"
    ):
        return PilotCheckResult("business_logic_dry_run_confirmed", True)

    return PilotCheckResult("business_logic_dry_run_confirmed", False, completed.stdout.strip())


def build_local_juiceshop_scan_command(python_executable=None, target_url=LOCAL_JUICESHOP_URL):
    if not is_allowed_local_scan_target(target_url):
        raise ValueError("local Juice Shop scan target must be localhost or 127.0.0.1")
    python_executable = python_executable or sys.executable
    return (
        python_executable,
        "-m",
        "core.scanner",
        "scan",
        "-u",
        target_url,
        "-m",
        "deep",
        "--crawl",
        "--max-urls",
        "10",
        "--report",
        "--report-formats",
        "json,html",
        "--print-findings",
    )


def newest_json_report(reports_dir=None):
    reports_dir = Path(reports_dir or (PROJECT_ROOT / "reports"))
    reports = sorted(
        reports_dir.glob("report_*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    return reports[0] if reports else None


def missing_required_report_fields(report_path):
    try:
        payload = json.loads(Path(report_path).read_text(encoding="utf-8"))
    except Exception:
        return list(REQUIRED_REPORT_FIELDS)
    return [field for field in REQUIRED_REPORT_FIELDS if field not in payload]


def run_local_juiceshop_scan_check(python_executable=None):
    command = build_local_juiceshop_scan_command(python_executable=python_executable)
    completed = _run_command(command)
    details = (completed.stdout + "\n" + completed.stderr).strip()
    if completed.returncode != 0:
        return PilotCheckResult("local_juiceshop_scan", False, details)

    report_path = newest_json_report()
    if report_path is None:
        return PilotCheckResult("local_juiceshop_scan", False, "no JSON report found")

    missing = missing_required_report_fields(report_path)
    if missing:
        return PilotCheckResult("local_juiceshop_scan", False, f"missing report fields: {', '.join(missing)}")

    return PilotCheckResult("local_juiceshop_scan", True, str(report_path))


def selected_checks(include_local_juiceshop_scan=False):
    checks = list(DEFAULT_CHECK_LABELS)
    if include_local_juiceshop_scan:
        checks.append("local_juiceshop_scan")
    return tuple(checks)


def run_pilot_readiness_checks(include_local_juiceshop_scan=False, python_executable=None):
    python_executable = python_executable or sys.executable
    results = [
        run_release_smoke_check(python_executable=python_executable),
        run_business_logic_dry_run_check(python_executable=python_executable),
    ]
    if include_local_juiceshop_scan:
        results.append(run_local_juiceshop_scan_check(python_executable=python_executable))
    return results


def print_results(results):
    passed = 0
    failed = 0
    for result in list(results or []):
        if result.passed:
            passed += 1
            print(f"[PASS] {result.label}")
        else:
            failed += 1
            print(f"[FAIL] {result.label}")
            if result.details:
                print(result.details)
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def build_arg_parser():
    parser = argparse.ArgumentParser(description="Run SentinelHunter pilot readiness checks.")
    parser.add_argument(
        "--include-local-juiceshop-scan",
        action="store_true",
        help="Also run the optional localhost-only Juice Shop scan.",
    )
    return parser


def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    results = run_pilot_readiness_checks(
        include_local_juiceshop_scan=args.include_local_juiceshop_scan,
        python_executable=sys.executable,
    )
    return print_results(results)


if __name__ == "__main__":
    raise SystemExit(main())
