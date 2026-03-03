import argparse
import inspect

from core.scan_controller import ScanController
from core.logger import log_info


def run_scan(target, profile=None, mode="quick", no_crawl=False):
    controller = ScanController(
        target=target,
        profile=profile,
        mode=mode,
        no_crawl=no_crawl
    )
    return controller.run()


def _extract_findings_container(results_obj):
    """
    Normalizes ScanController output to a mutable list we can extend/print.

    Supported:
    - list[Finding]
    - dict with findings list under common keys
    - None -> []
    """
    if results_obj is None:
        return [], None, None  # findings_list, parent_dict, key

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
    # 🔥 DEBUG: prove which file is running
    log_info(f"[DEBUG] Running scanner from: {__file__}")

    log_info("HARDENED SSRF DETECTOR ACTIVE")

    parser = argparse.ArgumentParser(description="SentinelHunter Scanner")

    parser.add_argument("-u", "--url", required=True, help="Target URL")

    parser.add_argument(
        "-m", "--mode",
        default="quick",
        choices=["quick", "balanced", "deep"],
        help="Scan mode"
    )

    parser.add_argument(
        "--no-crawl",
        action="store_true",
        help="Disable crawling and scan only the provided URL"
    )

    parser.add_argument(
        "--enable-modules",
        action="store_true",
        help="Enable external modular checks (safe extension layer)"
    )

    parser.add_argument(
        "--print-findings",
        action="store_true",
        help="Print findings summary to console"
    )

    args = parser.parse_args()

    # -----------------------------
    # CORE SCAN (UNCHANGED)
    # -----------------------------
    scan_id, results = run_scan(
        target=args.url,
        profile=None,
        mode=args.mode,
        no_crawl=args.no_crawl
    )

    findings_list, parent_dict, parent_key = _extract_findings_container(results)

    # 🔥 DEBUG: show core count
    log_info(f"[DEBUG] Core findings before modules: {len(findings_list)}")

    # -----------------------------
    # OPTIONAL MODULE LAYER
    # -----------------------------
    if args.enable_modules:
        try:
            from core.request_engine import RequestEngine
            from core.module_runner import ModuleRunner

            log_info("[ModuleRunner] Running external modules")

            engine = RequestEngine(timeout=6, retries=0, requests_per_second=5, verify_ssl=False)

            engine.set_cookie(
                name="PHPSESSID",
                value="occkcsscod4nt012oijv020ms9",
                domain="test.loopteck.com"
            )

            runner = ModuleRunner(engine)

            # ✅ Backward-compatible call:
            # If ModuleRunner.run_modules supports "mode", pass it. Otherwise call normally.
            extra_findings = []
            try:
                sig = inspect.signature(runner.run_modules)
                if "mode" in sig.parameters:
                    extra_findings = runner.run_modules(args.url, mode=args.mode) or []
                else:
                    extra_findings = runner.run_modules(args.url) or []
            except Exception:
                # safest fallback
                extra_findings = runner.run_modules(args.url) or []

            # 🔥 DEBUG: prove module count
            log_info(f"[DEBUG] ModuleRunner returned: {len(extra_findings)} findings")

            if extra_findings:
                findings_list.extend(extra_findings)

            # 🔥 DEBUG: prove merged count
            log_info(f"[DEBUG] Total after merge: {len(findings_list)}")

            if parent_dict is not None and parent_key is not None:
                parent_dict[parent_key] = findings_list

        except Exception as e:
            log_info(f"[ModuleRunner] Error: {e}")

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
                else:
                    vuln_type = getattr(f, "vuln_type", None) or getattr(f, "type", None) or "unknown"
                    severity = getattr(f, "severity", "") or ""
                    url = getattr(f, "url", "") or ""
                    parameter = getattr(f, "parameter", "") or ""
                    risk = getattr(f, "risk_score", "") or ""
                    conf = getattr(f, "confidence", "") or ""

                log_info(f"[Finding] {vuln_type} | {severity} | {url} | {parameter} | risk={risk} conf={conf}")

        except Exception as e:
            log_info(f"[Results] Failed to print findings: {e}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())