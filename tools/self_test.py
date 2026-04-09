import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run a threshold-based regression self-test against SentinelHunter."
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Homepage target to scan for baseline validation."
    )
    parser.add_argument(
        "--mode",
        help="Scan mode override. Defaults to the mode in baseline_expected.json."
    )
    parser.add_argument(
        "--baseline",
        default=str(Path(__file__).with_name("baseline_expected.json")),
        help="Path to the baseline threshold JSON file."
    )
    parser.add_argument(
        "--user-a-cookies",
        help="Path to a JSON cookie file for the User A request context."
    )
    parser.add_argument(
        "--user-b-cookies",
        help="Path to a JSON cookie file for the User B request context."
    )
    parser.add_argument(
        "--show-output",
        action="store_true",
        help="Print raw scanner output after the summary."
    )
    return parser.parse_args()


def load_baseline(path):
    baseline_path = Path(path)
    with baseline_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _normalize_cookie_mapping(raw):
    return {
        str(name): str(value)
        for name, value in dict(raw or {}).items()
        if str(name or "").strip()
    }


def _normalize_cookie_list(raw):
    normalized = []

    for item in list(raw or []):
        if not isinstance(item, dict):
            continue

        name = str(item.get("name") or "").strip()
        value = str(item.get("value") or "")

        if not name:
            continue

        normalized_item = {
            "name": name,
            "value": value
        }

        if item.get("domain"):
            normalized_item["domain"] = str(item.get("domain"))

        if item.get("path"):
            normalized_item["path"] = str(item.get("path"))

        normalized.append(normalized_item)

    return normalized


def _is_placeholder_auth(value):
    text = str(value or "").strip()
    if not text:
        return False

    markers = (
        "YOUR_USER_A_TOKEN",
        "YOUR_USER_B_TOKEN",
        "<TOKEN>",
        "PLACEHOLDER",
        "REPLACE_ME",
    )
    upper_text = text.upper()
    return any(marker.upper() in upper_text for marker in markers)


def _extract_authorization_from_headers(headers):
    for name, value in dict(headers or {}).items():
        if str(name or "").strip().lower() == "authorization":
            return str(value or "").strip()
    return ""


def _cookie_string_to_mapping(cookie_value):
    cookie_map = {}
    for chunk in str(cookie_value or "").split(";"):
        part = str(chunk or "").strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = str(name or "").strip()
        if not name:
            continue
        cookie_map[name] = str(value or "").strip()
    return cookie_map


def load_auth_context_file(path):
    cookie_path = Path(path)

    with cookie_path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)

    placeholder_detected = False
    profile = {}

    if isinstance(raw, dict):
        normalized_headers = {}
        if isinstance(raw.get("headers"), dict):
            normalized_headers = {
                str(name): str(value)
                for name, value in dict(raw.get("headers") or {}).items()
                if str(name or "").strip()
            }

        authorization = str(raw.get("authorization") or "").strip()
        token_value = str(raw.get("token") or "").strip()
        if not authorization and token_value:
            authorization = f"Bearer {token_value}"
        if not authorization:
            authorization = _extract_authorization_from_headers(normalized_headers)

        if authorization and _is_placeholder_auth(authorization):
            placeholder_detected = True
            authorization = ""
            print("[AUTH LOAD] Placeholder auth detected; context left unauthenticated")

        normalized_headers = {
            key: value
            for key, value in normalized_headers.items()
            if str(key or "").strip().lower() != "authorization"
        }

        cookie_value = raw.get("cookies")
        if isinstance(cookie_value, dict):
            profile["cookies"] = _normalize_cookie_mapping(cookie_value)
        elif isinstance(cookie_value, list):
            profile["cookies"] = _normalize_cookie_list(cookie_value)
        elif raw.get("cookie"):
            profile["cookies"] = _normalize_cookie_mapping(_cookie_string_to_mapping(raw.get("cookie")))
        elif not any(key in raw for key in ("authorization", "token", "headers", "cookies", "cookie")):
            profile["cookies"] = _normalize_cookie_mapping(raw)

        if normalized_headers:
            profile["headers"] = normalized_headers

        if authorization:
            profile["authorization"] = authorization

        if placeholder_detected and not profile.get("headers") and not profile.get("cookies"):
            profile["headers"] = {"Authorization": ""}

    if isinstance(raw, list):
        profile["cookies"] = _normalize_cookie_list(raw)

    if not isinstance(raw, (dict, list)):
        raise ValueError("Auth context file must contain a JSON object or JSON list.")

    if placeholder_detected:
        profile["_auth_load_state"] = "placeholder"

    profile = {
        key: value
        for key, value in profile.items()
        if value not in ({}, [], "", None)
    }

    if profile.get("authorization"):
        print("[AUTH LOAD] authorization loaded")
    elif profile.get("cookies"):
        print("[AUTH LOAD] cookie auth loaded")
    else:
        print("[AUTH LOAD] no auth loaded")

    return profile


def run_scan(project_root, target, mode, auth_context_profiles=None):
    env = dict(os.environ)
    env.setdefault("PYTHONUTF8", "1")

    if auth_context_profiles:
        command = [
            sys.executable,
            "-c",
            (
                "import json, os; "
                "from core.scan_controller import ScanController; "
                "from core.scanner import _extract_findings_container; "
                "from core.reporting.report_writer import write_json_report, write_html_report; "
                "target=os.environ['SH_TARGET']; "
                "mode=os.environ['SH_MODE']; "
                "profiles=json.loads(os.environ.get('SH_AUTH_CONTEXTS', '{}')); "
                "out_dir=os.environ.get('SH_OUT_DIR', 'reports'); "
                "controller=ScanController(target=target, mode=mode, auth_context_profiles=profiles); "
                "scan_id, results=controller.run(); "
                "findings_list, _, _=_extract_findings_container(results); "
                "json_path=write_json_report(out_dir=out_dir, scan_id=scan_id, target=target, mode=mode, findings=findings_list); "
                "print(f\"[Report] JSON saved: {json_path}\"); "
                "html_path=write_html_report(out_dir=out_dir, scan_id=scan_id, target=target, mode=mode, findings=findings_list); "
                "print(f\"[Report] HTML saved: {html_path}\")"
            )
        ]
        env["SH_TARGET"] = target
        env["SH_MODE"] = mode
        env["SH_AUTH_CONTEXTS"] = json.dumps(auth_context_profiles)
    else:
        command = [
            sys.executable,
            "-m",
            "core.scanner",
            "scan",
            "-u",
            target,
            "-m",
            mode,
            "--print-findings"
        ]

    process = subprocess.Popen(
        command,
        cwd=str(project_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        bufsize=1
    )

    output_lines = []
    if process.stdout is not None:
        for line in process.stdout:
            print(line, end="", flush=True)
            output_lines.append(line)

    return command, process.wait(), "".join(output_lines)


def extract_int(output, patterns):
    for pattern in patterns:
        match = re.search(pattern, output, re.MULTILINE)
        if match:
            return int(match.group(1))
    return None


def extract_selected_urls(output):
    return re.findall(r"Scanning URL \d+/\d+:\s+(\S+)", output, re.MULTILINE)


def evaluate(output, exit_code, baseline):
    checks = []

    def add_check(name, passed, detail, info=False):
        checks.append({
            "name": name,
            "passed": passed,
            "detail": detail,
            "info": bool(info)
        })

    urls_collected = extract_int(output, [r"URLs collected:\s+(\d+)"])
    parameterized_urls = extract_int(output, [r"Parameterized URLs discovered:\s+(\d+)"])
    final_url_batch_size = extract_int(output, [r"Final URL batch size:\s+(\d+)"])
    findings_total = extract_int(output, [r"\[ScanController\] Findings:\s+(\d+)", r"Total findings\s+(\d+)"])
    selected_urls = extract_selected_urls(output)
    degraded_discovery = re.search(r"^\[CRAWLER\] DISCOVERY DEGRADED:.*$", output, re.MULTILINE)
    auth_diff_started = "[AUTH_DIFF] Starting auth differential analysis" in output
    auth_diff_compared = re.search(r"\[(?:AUTH_DIFF|Auth Diff)\] Compared (\d+) context pairs", output)
    auth_sanity = re.search(r"\[AUTH_DIFF\] Auth context sanity checked (\d+) sensitive endpoints", output)
    clustered_anomaly = re.search(r"user_state_server_error_anomaly", output, re.IGNORECASE)
    clustered_anomaly_summary = re.search(
        r"\[AUTH_DIFF\] clustered user_state_server_error_anomaly findings: (\d+)",
        output
    )
    client_report_present = False
    report_paths = []
    for pattern in [r"\[Report\] JSON saved:\s+(.+)", r"\[Report\] HTML saved:\s+(.+)"]:
        for match in re.findall(pattern, output):
            report_paths.append(match.strip())

    for report_path in report_paths:
        try:
            if report_path.lower().endswith(".json") and os.path.isfile(report_path):
                with open(report_path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                findings = payload.get("findings") or []
                for finding in findings:
                    vuln_type = str(finding.get("vuln_type") or finding.get("type") or "").lower()
                    title = str(finding.get("title") or "")
                    summary = str(finding.get("summary") or finding.get("description") or "")
                    url = str(finding.get("url") or finding.get("affected_url") or "")
                    combined_text = (vuln_type + " " + title + " " + summary).lower()
                    is_auth_finding = any(
                        token in combined_text
                        for token in ["bola", "idor", "auth_diff", "confirmed_bola_candidate", "possible_idor", "cross-user"]
                    )
                    if is_auth_finding and title and url:
                        client_report_present = True
                        break
            elif report_path.lower().endswith(".html") and os.path.isfile(report_path):
                with open(report_path, "r", encoding="utf-8") as handle:
                    html_text = handle.read()
                if any(
                    token in html_text
                    for token in [
                        "Broken Object Level Authorization",
                        "Insecure Direct Object Reference",
                        "OWASP A01: Broken Access Control",
                        "CWE-639",
                        "/api/Addresss",
                        "/api/Cards",
                    ]
                ):
                    client_report_present = True
        except Exception:
            pass
        if client_report_present:
            break

    add_check(
        "Process exit",
        exit_code == 0,
        f"exit_code={exit_code}"
    )
    add_check(
        "No traceback",
        "Traceback (most recent call last):" not in output,
        "traceback not present"
    )

    if urls_collected is None:
        add_check("URLs collected", False, "metric missing from output")
    else:
        urls_collected_passed = urls_collected >= int(baseline["min_urls_collected"])
        urls_collected_detail = (
            f"{urls_collected} (PASS >= {baseline['min_urls_collected']})"
            if urls_collected_passed
            else f"{urls_collected} (FAIL < {baseline['min_urls_collected']})"
        )
        if not urls_collected_passed and degraded_discovery is not None:
            urls_collected_detail += f" | diagnostic: {degraded_discovery.group(0)}"
        add_check(
            "URLs collected",
            urls_collected_passed,
            urls_collected_detail
        )

    if parameterized_urls is None:
        add_check("Parameterized URLs", False, "metric missing from output")
    else:
        add_check(
            "Parameterized URLs",
            parameterized_urls >= int(baseline["min_parameterized_urls"]),
            f"{parameterized_urls} (PASS >= {baseline['min_parameterized_urls']})"
            if parameterized_urls >= int(baseline["min_parameterized_urls"])
            else f"{parameterized_urls} (FAIL < {baseline['min_parameterized_urls']})"
        )

    if final_url_batch_size is None:
        add_check("Final URL batch size", False, "metric missing from output")
    else:
        add_check(
            "Final URL batch size",
            final_url_batch_size >= int(baseline["min_final_url_batch_size"]),
            f"{final_url_batch_size} (PASS >= {baseline['min_final_url_batch_size']})"
            if final_url_batch_size >= int(baseline["min_final_url_batch_size"])
            else f"{final_url_batch_size} (FAIL < {baseline['min_final_url_batch_size']})"
        )

    if findings_total is None:
        add_check("Findings total", False, "metric missing from output")
    else:
        add_check(
            "Findings total",
            findings_total >= int(baseline["min_findings"]),
            f"{findings_total} (PASS >= {baseline['min_findings']})"
            if findings_total >= int(baseline["min_findings"])
            else f"{findings_total} (FAIL < {baseline['min_findings']})"
        )

    for marker in baseline.get("required_markers", []):
        add_check(
            f"Marker: {marker}",
            marker in output,
            "present" if marker in output else "missing"
        )

    if final_url_batch_size and not selected_urls:
        add_check(
            "Selected URL parsing",
            False,
            "final batch reported but selected URLs could not be parsed"
        )
    else:
        add_check(
            "Selected URL parsing",
            True,
            f"parsed={len(selected_urls)}"
        )

    for forbidden in baseline.get("forbidden_substrings", []):
        forbidden_matches = [url for url in selected_urls if forbidden in url]
        add_check(
            f"Forbidden substring: {forbidden}",
            not forbidden_matches,
            "not present in selected URLs"
            if not forbidden_matches
            else f"present in {len(forbidden_matches)} selected URL(s)"
        )

    if "Scan context: Multi-context (Auth enabled)" in output:
        add_check(
            "Auth diff started",
            auth_diff_started,
            "present" if auth_diff_started else "missing"
        )
        add_check(
            "Auth diff compared pairs",
            auth_diff_compared is not None,
            auth_diff_compared.group(1) + " pairs" if auth_diff_compared else "missing"
        )
        add_check(
            "Auth context sanity",
            auth_sanity is not None,
            auth_sanity.group(0) if auth_sanity else "missing"
        )
        add_check(
            "Clustered user-state anomaly present",
            clustered_anomaly is not None,
            "present" if clustered_anomaly else "missing"
        )
        add_check(
            "Clustered anomaly summary",
            clustered_anomaly_summary is not None,
            clustered_anomaly_summary.group(1) if clustered_anomaly_summary else "missing"
        )
        add_check(
            "Client-ready auth report present",
            client_report_present,
            "present" if client_report_present else "missing"
        )

    if (
        "[CRAWLER] DISCOVERY DEGRADED" in output
        or "seed_5xx" in output
        or "retry_failed" in output
    ):
        add_check(
            "Discovery degraded diagnostic",
            True,
            "Discovery quality degraded by unhealthy seed response; low URL count may be target-side, not crawler failure",
            info=True
        )

    return checks


def print_summary(command, checks):
    print("SentinelHunter baseline self-test")
    print(f"Command: {' '.join(command)}")

    failures = 0
    for check in checks:
        if check.get("info"):
            print(f"[INFO] {check['detail']}")
            continue

        status = "PASS" if check["passed"] else "FAIL"
        print(f"[{status}] {check['name']}: {check['detail']}")
        if not check["passed"]:
            failures += 1

    print(f"Summary: {len(checks) - failures} passed, {failures} failed")
    return failures


def main():
    args = parse_args()
    baseline = load_baseline(args.baseline)
    project_root = Path(__file__).resolve().parents[1]
    mode = args.mode or baseline.get("mode", "balanced")
    auth_context_profiles = {}

    try:
        if args.user_a_cookies:
            auth_context_profiles["user_a"] = load_auth_context_file(args.user_a_cookies)

        if args.user_b_cookies:
            auth_context_profiles["user_b"] = load_auth_context_file(args.user_b_cookies)
    except json.JSONDecodeError as exc:
        print(f"Invalid cookie JSON: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    command, exit_code, output = run_scan(
        project_root,
        args.target,
        mode,
        auth_context_profiles=auth_context_profiles or None
    )
    checks = evaluate(output, exit_code, baseline)
    failures = print_summary(command, checks)

    if args.show_output:
        print("\n--- Raw scanner output ---")
        print(output)

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
