import argparse
import inspect
import sys

from core.scan_controller import ScanController
from core.logger import log_info
from core.cli_gui import select_mode


# --------------------------------
# VERSION INFORMATION (ADDITIVE)
# --------------------------------
VERSION = "0.9.0-beta"

BANNER = f"""
========================================
   SentinelHunter v{VERSION}
   Enterprise Web Security Scanner
----------------------------------------
Authorized security testing only.
The author is not responsible for misuse.
========================================
"""


def run_scan(target, profile=None, mode="quick", no_crawl=False):
    controller = ScanController(
        target=target,
        profile=profile,
        mode=mode,
        no_crawl=no_crawl
    )
    return controller.run()


def _extract_findings_container(results_obj):

    if results_obj is None:
        return [], None, None

    if isinstance(results_obj, list):
        return results_obj, None, None

    if isinstance(results_obj, dict):
        for key in ("findings", "results", "vulns", "issues"):
            val = results_obj.get(key)
            if isinstance(val, list):
                return val, results_obj, key

        results_obj["findings"] = []
        return results_obj["findings"], results_obj, "findings"

    return [results_obj], None, None


def main():

    # --------------------------------
    # BANNER DISPLAY
    # --------------------------------
    print(BANNER)

    log_info(f"[DEBUG] Running scanner from: {__file__}")
    log_info("HARDENED SSRF DETECTOR ACTIVE")

    parser = argparse.ArgumentParser(
        prog="sentinelhunter",
        description="SentinelHunter Enterprise Web Security Scanner"
    )

    # --------------------------------
    # VERSION
    # --------------------------------
    parser.add_argument(
        "--version",
        action="version",
        version=f"SentinelHunter {VERSION}"
    )

    # --------------------------------
    # SUBCOMMANDS
    # --------------------------------
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser("scan", help="Run a security scan")

    scan_parser.add_argument(
        "-u", "--url",
        required=True,
        help="Target URL"
    )

    scan_parser.add_argument(
        "-m", "--mode",
        choices=["quick", "balanced", "deep"],
        help="Scan mode"
    )

    scan_parser.add_argument(
        "--no-crawl",
        action="store_true",
        help="Disable crawling and scan only the provided URL"
    )

    scan_parser.add_argument(
        "--enable-modules",
        action="store_true",
        help="Enable external modular checks (safe extension layer)"
    )

    scan_parser.add_argument(
        "--print-findings",
        action="store_true",
        help="Print findings summary to console"
    )

    scan_parser.add_argument(
        "--report",
        action="store_true",
        help="Generate JSON + HTML report files"
    )

    scan_parser.add_argument(
        "--out-dir",
        default="reports",
        help="Output directory for reports (default: reports)"
    )

    args = parser.parse_args()

    # --------------------------------
    # COMMAND CHECK
    # --------------------------------
    if args.command != "scan":
        parser.print_help()
        return 0

    # --------------------------------
    # CLI GUI MODE SELECTOR
    # --------------------------------
    if not args.mode:
        args.mode = select_mode()

    # -----------------------------
    # URL VALIDATION (add this)
    # -----------------------------
    if not args.url.startswith(("http://", "https://")):
        print("Invalid URL. Example: https://target.com")
        return 1


    # -----------------------------
    # CORE SCAN
    # -----------------------------
    scan_id, results = run_scan(
        target=args.url,
        profile=None,
        mode=args.mode,
        no_crawl=args.no_crawl
    )
    findings_list, parent_dict, parent_key = _extract_findings_container(results)

    log_info(f"[DEBUG] Core findings before modules: {len(findings_list)}")

    # -----------------------------
    # OPTIONAL MODULE LAYER
    # -----------------------------
    if args.enable_modules:
        try:
            from core.request_engine import RequestEngine
            from core.module_runner import ModuleRunner

            log_info("[ModuleRunner] Running external modules")

            engine = RequestEngine(timeout=5, retries=0, requests_per_second=20)

            engine.set_cookie(
                name="PHPSESSID",
                value="occkcsscod4nt012oijv020ms9",
                domain="test.loopteck.com"
            )

            runner = ModuleRunner(engine)

            extra_findings = []

            try:
                sig = inspect.signature(runner.run_modules)

                if "mode" in sig.parameters:
                    extra_findings = runner.run_modules(args.url, mode=args.mode) or []
                else:
                    extra_findings = runner.run_modules(args.url) or []

            except Exception:
                extra_findings = runner.run_modules(args.url) or []

            log_info(f"[DEBUG] ModuleRunner returned: {len(extra_findings)} findings")

            if extra_findings:
                findings_list.extend(extra_findings)

            log_info(f"[DEBUG] Total after merge: {len(findings_list)}")

            if parent_dict is not None and parent_key is not None:
                parent_dict[parent_key] = findings_list

        except Exception as e:
            log_info(f"[ModuleRunner] Error: {e}")

    # -----------------------------
    # OPTIONAL REPORT OUTPUT
    # -----------------------------
    if args.report:
        try:
            from core.reporting.report_writer import write_json_report, write_html_report

            json_path = write_json_report(
                out_dir=args.out_dir,
                scan_id=scan_id,
                target=args.url,
                mode=args.mode,
                findings=findings_list
            )

            html_path = write_html_report(
                out_dir=args.out_dir,
                scan_id=scan_id,
                target=args.url,
                mode=args.mode,
                findings=findings_list
            )

            log_info(f"[Report] JSON saved: {json_path}")
            log_info(f"[Report] HTML saved: {html_path}")

        except Exception as e:
            log_info(f"[Report] Failed to generate report: {e}")

    # -----------------------------
    # OPTIONAL OUTPUT
    # -----------------------------
    if args.print_findings:
        try:

            log_info(f"[Results] ScanID={scan_id} | Total findings: {len(findings_list)}")

            for f in findings_list:

                if isinstance(f, dict):

                    vuln_type = f.get("vuln_type") or f.get("type") or "unknown"
                    severity = f.get("severity") or ""
                    url = f.get("url") or ""
                    parameter = f.get("parameter") or ""
                    risk = f.get("risk_score") or ""
                    conf = f.get("confidence") or ""
                    payload = f.get("payload")
                    evidence = f.get("evidence")

                else:

                    vuln_type = getattr(f, "vuln_type", None) or getattr(f, "type", None) or "unknown"
                    severity = getattr(f, "severity", "") or ""
                    url = getattr(f, "url", "") or ""
                    parameter = getattr(f, "parameter", "") or ""
                    risk = getattr(f, "risk_score", "") or ""
                    conf = getattr(f, "confidence", "") or ""
                    payload = getattr(f, "payload", None)
                    evidence = getattr(f, "evidence", None)

                log_info(
                    f"[Finding] {vuln_type} | {severity} | {url} | {parameter} | risk={risk} conf={conf}"
                )

                # -----------------------------
                # NEW (PoC Output – additive)
                # -----------------------------
                if payload:
                    log_info(f"[PoC] Payload: {payload}")

                if evidence:
                    log_info(f"[Evidence] {str(evidence)[:120]}")

                if payload and url:
                    log_info(f"[Reproduce] curl \"{url}\"")

        except Exception as e:
            log_info(f"[Results] Failed to print findings: {e}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())