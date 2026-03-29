import argparse
import inspect
import sys

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.scan_controller import MODE_URL_LIMITS, ScanController
from core.logger import log_info, set_verbose
from core.cli_gui import launch_scan_wizard, select_mode


# --------------------------------
# VERSION INFORMATION (ADDITIVE)
# --------------------------------
VERSION = "0.9.1-beta"

BANNER = f"""
========================================
   SentinelHunter v{VERSION}
   Enterprise Web Security Scanner
----------------------------------------
Authorized security testing only.
The author is not responsible for misuse.
========================================
"""

MODE_HELP = (
    "Scan mode. If omitted, the interactive selector is shown.\n"
    "quick: quickest first-pass scan, crawl depth 1, scans up to 10 URLs.\n"
    "balanced: recommended general-purpose scan, crawl depth 1, scans up to 20 URLs.\n"
    "deep: broader, slower scan with additional payload paths, crawl depth 1, scans up to 35 URLs."
)
FEATURE_HELP = (
    "Select built-in feature groups.\n"
    "If omitted, standard built-in coverage runs.\n"
    "When set, the passive/active core pipeline still runs, but enrichment is limited to the selected groups.\n"
    "Supported groups:\n"
    "  core      - passive/active core pipeline only\n"
    "  auth      - auth and CSRF posture enrichment\n"
    "  misconfig - cookie, header, and CORS posture enrichment\n"
    "  api       - GraphQL/OpenAPI posture enrichment\n"
    "  client    - JS exposure and client-token posture enrichment\n"
    "  advanced  - upload, race, and AI prompt posture enrichment\n"
    "  modules   - optional external module layer\n"
    "  default   - standard built-in coverage (recommended)\n"
    "  all       - standard built-in coverage plus modules\n"
    "Examples: --features core,misconfig   --features default   --features all"
)
REPORT_FORMATS_HELP = (
    "Choose report file formats. Implies report generation.\n"
    "Supported values: json, html, json,html, html,json, both"
)
SUPPORTED_FEATURE_GROUPS = {
    "core",
    "auth",
    "misconfig",
    "api",
    "client",
    "advanced",
    "modules",
    "default",
    "all"
}
DEFAULT_FEATURE_GROUPS = {
    "core",
    "auth",
    "misconfig",
    "api",
    "client",
    "advanced"
}
SUPPORTED_REPORT_FORMATS = {"json", "html"}
RESULTS_CONSOLE = Console()


def parse_csv_arg(raw_value):
    return [
        item.strip().lower()
        for item in str(raw_value or "").split(",")
        if item.strip()
    ]


def resolve_feature_groups(raw_value):
    if not raw_value:
        return None

    selected = set()

    for token in parse_csv_arg(raw_value):
        if token not in SUPPORTED_FEATURE_GROUPS:
            raise ValueError(
                "Unsupported feature group "
                f"'{token}'. Supported groups: {', '.join(sorted(SUPPORTED_FEATURE_GROUPS))}"
            )

        if token == "default":
            selected.update(DEFAULT_FEATURE_GROUPS)
        elif token == "all":
            selected.update(DEFAULT_FEATURE_GROUPS)
            selected.add("modules")
        else:
            selected.add(token)

    return selected or None


def resolve_report_formats(report_flag, raw_value):
    if not report_flag and not raw_value:
        return []

    tokens = parse_csv_arg(raw_value) if raw_value else ["json", "html"]
    normalized = set()

    for token in tokens:
        if token == "both":
            normalized.update(SUPPORTED_REPORT_FORMATS)
            continue

        if token not in SUPPORTED_REPORT_FORMATS:
            raise ValueError(
                "Unsupported report format "
                f"'{token}'. Supported values: both, json, html"
            )

        normalized.add(token)

    return [fmt for fmt in ("json", "html") if fmt in normalized]


def format_group_list(groups):
    if not groups:
        return "default"

    ordered = [
        group for group in
        ("core", "auth", "misconfig", "api", "client", "advanced", "modules")
        if group in groups
    ]

    return ",".join(ordered)


def run_scan(target, profile=None, mode="quick", no_crawl=False, feature_groups=None, max_urls_override=None):
    controller = ScanController(
        target=target,
        profile=profile,
        mode=mode,
        no_crawl=no_crawl,
        feature_groups=feature_groups,
        max_urls_override=max_urls_override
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


def _format_terminal_value(value):
    if value in (None, ""):
        return ""

    if isinstance(value, dict):
        return "\n".join(f"{key}: {val}" for key, val in value.items())

    if isinstance(value, (list, tuple, set)):
        return "\n".join(str(item) for item in value if item not in (None, ""))

    return str(value)


def _normalize_finding_for_terminal(finding):
    if isinstance(finding, dict):
        vuln_type = finding.get("vuln_type") or finding.get("type") or "unknown"
        severity = finding.get("severity") or ""
        url = finding.get("url") or ""
        parameter = finding.get("parameter") or ""
        risk = finding.get("risk_score") or ""
        confidence = finding.get("confidence") or ""
        payload = finding.get("payload")
        evidence = finding.get("evidence")
    else:
        vuln_type = getattr(finding, "vuln_type", None) or getattr(finding, "type", None) or "unknown"
        severity = getattr(finding, "severity", "") or ""
        url = getattr(finding, "url", "") or ""
        parameter = getattr(finding, "parameter", "") or ""
        risk = getattr(finding, "risk_score", "") or ""
        confidence = getattr(finding, "confidence", "") or ""
        payload = getattr(finding, "payload", None)
        evidence = getattr(finding, "evidence", None)

    return {
        "vuln_type": str(vuln_type),
        "severity": str(severity),
        "url": str(url),
        "parameter": str(parameter),
        "risk": _format_terminal_value(risk),
        "confidence": _format_terminal_value(confidence),
        "payload": _format_terminal_value(payload),
        "evidence": _format_terminal_value(evidence)
    }


def _render_terminal_findings(scan_id, findings_list):
    normalized_findings = [
        _normalize_finding_for_terminal(finding)
        for finding in findings_list
    ]

    summary_panel = Table(show_header=False, box=None, pad_edge=False)
    summary_panel.add_column(style="bold cyan")
    summary_panel.add_column()
    summary_panel.add_row("Scan ID", str(scan_id))
    summary_panel.add_row("Total findings", str(len(normalized_findings)))

    RESULTS_CONSOLE.print()
    RESULTS_CONSOLE.print(
        Panel(
            summary_panel,
            title="Findings",
            border_style="cyan"
        )
    )

    if not normalized_findings:
        RESULTS_CONSOLE.print(
            Panel(
                "No findings reported.",
                border_style="cyan"
            )
        )
        return

    summary_table = Table(box=box.SIMPLE_HEAVY, header_style="bold cyan")
    summary_table.add_column("#", justify="right", no_wrap=True)
    summary_table.add_column("Severity", no_wrap=True)
    summary_table.add_column("Type", no_wrap=True)
    summary_table.add_column("Detail")
    summary_table.add_column("Risk/Conf", no_wrap=True)
    summary_table.add_column("URL")

    for index, finding in enumerate(normalized_findings, start=1):
        risk_conf = "-"
        if finding["risk"] or finding["confidence"]:
            risk_conf = f"{finding['risk'] or '-'} / {finding['confidence'] or '-'}"

        summary_table.add_row(
            str(index),
            finding["severity"] or "-",
            finding["vuln_type"],
            finding["parameter"] or "-",
            risk_conf,
            finding["url"] or "-"
        )

    RESULTS_CONSOLE.print(summary_table)

    for index, finding in enumerate(normalized_findings, start=1):
        detail_table = Table(show_header=False, box=None, pad_edge=False)
        detail_table.add_column(style="bold cyan")
        detail_table.add_column()

        detail_table.add_row("Affected URL", finding["url"] or "-")

        if finding["parameter"]:
            detail_table.add_row("Parameter / location", finding["parameter"])

        if finding["payload"]:
            detail_table.add_row("Payload", finding["payload"])

        if finding["evidence"]:
            detail_table.add_row("Evidence", finding["evidence"])

        if finding["payload"] and finding["url"]:
            detail_table.add_row("Reproduce", f'curl "{finding["url"]}"')

        RESULTS_CONSOLE.print(
            Panel(
                detail_table,
                title=f"Finding {index}: {finding['vuln_type']}",
                subtitle=finding["severity"] or None,
                border_style="cyan"
            )
        )


def main():

    # --------------------------------
    # BANNER DISPLAY
    # --------------------------------
    print(BANNER)

    parser = argparse.ArgumentParser(
        prog="sentinelhunter",
        description=(
            "SentinelHunter Enterprise Web Security Scanner.\n"
            "The default core scan runs passive, active, and enrichment stages."
        ),
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sentinelhunter                    # interactive launcher\n"
            "  sentinelhunter scan -u https://target.com -m balanced --print-findings\n"
            "  sentinelhunter scan -u https://target.com --no-crawl --features core,misconfig\n"
            "  sentinelhunter scan -u https://target.com -m deep --report-formats html"
        )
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

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run the stabilized core scan pipeline",
        description=(
            "Run the stabilized core scan pipeline.\n"
            "By default this runs passive, active, and enrichment stages.\n"
            "Optional external modules remain disabled unless --enable-modules or --features modules is set."
        ),
        formatter_class=argparse.RawTextHelpFormatter
    )

    scan_parser.add_argument(
        "-u", "--url",
        required=True,
        help="Target URL (http:// or https://)"
    )

    scan_parser.add_argument(
        "-m", "--mode",
        choices=["quick", "balanced", "deep"],
        help=MODE_HELP
    )

    crawl_group = scan_parser.add_mutually_exclusive_group()

    crawl_group.add_argument(
        "--crawl",
        action="store_true",
        help="Explicitly crawl same-origin pages discovered from the target (default behavior)"
    )

    crawl_group.add_argument(
        "--no-crawl",
        action="store_true",
        help="Scan only the exact target URL without same-origin crawling"
    )

    scan_parser.add_argument(
        "--features",
        help=FEATURE_HELP
    )

    scan_parser.add_argument(
        "--enable-modules",
        action="store_true",
        help="Compatibility alias for including the optional external module layer"
    )

    scan_parser.add_argument(
        "--print-findings",
        action="store_true",
        help="Print finding summaries, including payload/evidence when available"
    )

    scan_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show detailed detector validation logs, rejection reasons, and stage diagnostics"
    )

    scan_parser.add_argument(
        "--report",
        action="store_true",
        help="Convenience alias for generating both JSON and HTML reports"
    )

    scan_parser.add_argument(
        "--report-formats",
        help=REPORT_FORMATS_HELP
    )

    scan_parser.add_argument(
        "--out-dir",
        default="reports",
        help="Directory for generated report files when reports are enabled (default: reports)"
    )

    if len(sys.argv) == 1:
        args = launch_scan_wizard(
            default_out_dir="reports",
            supported_feature_groups=sorted(SUPPORTED_FEATURE_GROUPS)
        )
        if args is None:
            return 0
    else:
        args = parser.parse_args()

    # --------------------------------
    # COMMAND CHECK
    # --------------------------------
    if args.command != "scan":
        parser.print_help()
        return 0

    set_verbose(getattr(args, "verbose", False))
    log_info(f"[DEBUG] Running scanner from: {__file__}")
    log_info("HARDENED SSRF DETECTOR ACTIVE")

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

    try:
        selected_feature_groups = resolve_feature_groups(args.features)
        report_formats = resolve_report_formats(args.report, args.report_formats)
    except ValueError as exc:
        parser.error(str(exc))

    modules_enabled = args.enable_modules or (
        selected_feature_groups is not None and "modules" in selected_feature_groups
    )

    selected_url_limit = getattr(args, "max_urls", None) or MODE_URL_LIMITS.get(
        args.mode,
        MODE_URL_LIMITS["balanced"]
    )

    log_info(
        f"[CLI] Crawl mode: {'disabled (--no-crawl)' if args.no_crawl else 'enabled (same-origin)'}"
    )
    log_info(
        f"[CLI] URL limit: {selected_url_limit}"
        f"{' (custom override)' if getattr(args, 'max_urls', None) else ' (mode default)'}"
    )
    log_info(f"[CLI] Log output: {'verbose' if args.verbose else 'normal'}")
    log_info(f"[CLI] Feature groups: {format_group_list(selected_feature_groups)}")
    log_info(f"[CLI] Report formats: {','.join(report_formats) if report_formats else 'none'}")


    # -----------------------------
    # CORE SCAN
    # -----------------------------
    scan_id, results = run_scan(
        target=args.url,
        profile=None,
        mode=args.mode,
        no_crawl=args.no_crawl,
        feature_groups=selected_feature_groups,
        max_urls_override=getattr(args, "max_urls", None)
    )
    findings_list, parent_dict, parent_key = _extract_findings_container(results)

    log_info(f"[DEBUG] Core findings before modules: {len(findings_list)}")

    # -----------------------------
    # OPTIONAL MODULE LAYER
    # -----------------------------
    if modules_enabled:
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
    if report_formats:
        try:
            from core.reporting.report_writer import write_json_report, write_html_report

            if "json" in report_formats:
                json_path = write_json_report(
                    out_dir=args.out_dir,
                    scan_id=scan_id,
                    target=args.url,
                    mode=args.mode,
                    findings=findings_list
                )
                log_info(f"[Report] JSON saved: {json_path}")

            if "html" in report_formats:
                html_path = write_html_report(
                    out_dir=args.out_dir,
                    scan_id=scan_id,
                    target=args.url,
                    mode=args.mode,
                    findings=findings_list
                )
                log_info(f"[Report] HTML saved: {html_path}")

        except Exception as e:
            log_info(f"[Report] Failed to generate report: {e}")

    # -----------------------------
    # OPTIONAL OUTPUT
    # -----------------------------
    if args.print_findings:
        try:

            log_info(f"[Results] ScanID={scan_id} | Total findings: {len(findings_list)}")
            _render_terminal_findings(scan_id, findings_list)
            return 0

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
