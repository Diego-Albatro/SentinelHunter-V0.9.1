import argparse
import subprocess
import sys
from dataclasses import dataclass
from urllib.parse import urlparse


DEFAULT_COMPILE_TARGETS = (
    "core/report_quality.py",
    "core/api_js_discovery.py",
    "core/access_bypass_validator.py",
    "core/auth_context_preflight.py",
    "core/business_logic/manifest.py",
    "core/business_logic/validator.py",
    "core/business_logic/finding_builder.py",
    "tools/business_logic_dry_run.py",
)

DEFAULT_UNITTEST_MODULES = (
    "tests.test_discovery_quality",
    "tests.test_auth_context_preflight",
    "tests.test_access_bypass_validator",
    "tests.test_api_js_discovery",
    "tests.test_business_logic_manifest",
    "tests.test_business_logic_validator",
    "tests.test_business_logic_finding_builder",
    "tests.test_business_logic_dry_run_tool",
    "tests.test_business_logic_templates",
    "tests.test_report_quality",
    "tests.test_report_url_preservation",
)

QUICK_UNITTEST_MODULES = (
    "tests.test_access_bypass_validator",
    "tests.test_api_js_discovery",
    "tests.test_business_logic_validator",
    "tests.test_report_quality",
)

LOCAL_SCAN_URL = "http://localhost:3000"
LOCAL_SCAN_ALLOWED_HOSTS = {"localhost", "127.0.0.1"}


@dataclass(frozen=True)
class SmokeCheck:
    label: str
    command: tuple


def is_allowed_local_scan_target(url):
    parsed = urlparse(str(url or ""))
    return parsed.scheme in {"http", "https"} and parsed.hostname in LOCAL_SCAN_ALLOWED_HOSTS


def compile_checks(python_executable):
    return [
        SmokeCheck(
            label=f"py_compile {target}",
            command=(python_executable, "-m", "py_compile", target),
        )
        for target in DEFAULT_COMPILE_TARGETS
    ]


def unittest_checks(python_executable, quick=False):
    modules = QUICK_UNITTEST_MODULES if quick else DEFAULT_UNITTEST_MODULES
    return [
        SmokeCheck(
            label=f"unittest {module}",
            command=(python_executable, "-m", "unittest", module),
        )
        for module in modules
    ]


def local_scan_check(python_executable, target_url=LOCAL_SCAN_URL):
    if not is_allowed_local_scan_target(target_url):
        raise ValueError("local scan target must be localhost or 127.0.0.1")

    return SmokeCheck(
        label=f"local scan {target_url}",
        command=(
            python_executable,
            "-m",
            "core.scanner",
            "scan",
            "-u",
            target_url,
            "-m",
            "quick",
            "--no-crawl",
            "--max-urls",
            "1",
            "--report",
            "--report-formats",
            "json,html",
            "--print-findings",
        ),
    )


def selected_checks(python_executable=None, quick=False, include_local_scan=False):
    python_executable = python_executable or sys.executable
    checks = []
    checks.extend(compile_checks(python_executable))
    checks.extend(unittest_checks(python_executable, quick=quick))
    if include_local_scan:
        checks.append(local_scan_check(python_executable))
    return checks


def run_check(check):
    completed = subprocess.run(
        list(check.command),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
    )
    return completed.returncode, completed.stdout, completed.stderr


def run_checks(checks):
    passed = 0
    failed = 0

    for check in checks:
        return_code, stdout_text, stderr_text = run_check(check)
        if return_code == 0:
            passed += 1
            print(f"[PASS] {check.label}")
            continue

        failed += 1
        print(f"[FAIL] {check.label}")
        if stdout_text.strip():
            print(stdout_text.rstrip())
        if stderr_text.strip():
            print(stderr_text.rstrip())

    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def build_arg_parser():
    parser = argparse.ArgumentParser(description="Run SentinelHunter release baseline smoke checks.")
    parser.add_argument("--quick", action="store_true", help="Run a smaller focused unit test set.")
    parser.add_argument(
        "--include-local-scan",
        action="store_true",
        help="Also run the optional localhost quick scan.",
    )
    return parser


def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    checks = selected_checks(
        python_executable=sys.executable,
        quick=args.quick,
        include_local_scan=args.include_local_scan,
    )
    return run_checks(checks)


if __name__ == "__main__":
    raise SystemExit(main())
