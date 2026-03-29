import argparse

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

console = Console()
STANDARD_MODE_URL_LIMITS = {
    "quick": 10,
    "balanced": 20,
    "deep": 35,
}


def select_mode():

    console.print("\n[bold cyan]SentinelHunter Scan Mode[/bold cyan]\n")

    console.print("[1] Quick Scan - quickest first-pass scan, crawl depth 1, up to 10 URLs")
    console.print("[2] Balanced Scan - recommended general-purpose scan, crawl depth 1, up to 20 URLs")
    console.print("[3] Deep Scan - broader, slower scan with additional payload paths, crawl depth 1, up to 35 URLs")
    console.print("[4] Custom URL Limit - balanced scan behavior with a manual URL cap\n")

    choice = Prompt.ask(
        "Select scan mode",
        choices=["1", "2", "3", "4"],
        default="2"
    )

    if choice == "1":
        return {
            "mode": "quick",
            "mode_label": "quick",
            "max_urls": STANDARD_MODE_URL_LIMITS["quick"]
        }
    elif choice == "2":
        return {
            "mode": "balanced",
            "mode_label": "balanced",
            "max_urls": STANDARD_MODE_URL_LIMITS["balanced"]
        }
    elif choice == "3":
        return {
            "mode": "deep",
            "mode_label": "deep",
            "max_urls": STANDARD_MODE_URL_LIMITS["deep"]
        }
    elif choice == "4":
        custom_limit = _ask_custom_url_limit()
        if custom_limit is None:
            return None
        return {
            "mode": "balanced",
            "mode_label": "custom URL limit (balanced behavior)",
            "max_urls": custom_limit
        }

    # fallback (should never happen)
    return {
        "mode": "balanced",
        "mode_label": "balanced",
        "max_urls": STANDARD_MODE_URL_LIMITS["balanced"]
    }


def _ask_custom_url_limit():
    while True:
        raw_value = Prompt.ask("Custom URL limit").strip()

        if raw_value.lower() in {"q", "quit", "exit"}:
            return None

        try:
            url_limit = int(raw_value)
        except ValueError:
            console.print("[red]Enter a positive whole number for the custom URL limit.[/red]")
            continue

        if url_limit <= 0:
            console.print("[red]Enter a positive whole number for the custom URL limit.[/red]")
            continue

        return url_limit


def _ask_target_url():
    while True:
        target = console.input("Target URL (required, e.g. https://example.com): ").strip()

        if target.lower() in {"q", "quit", "exit"}:
            return None

        if not target:
            console.print("[red]Target URL is required. Enter a full http:// or https:// URL, or type 'q' to cancel.[/red]")
            continue

        if target.startswith(("http://", "https://")):
            return target

        console.print("[red]Enter a full http:// or https:// URL, or type 'q' to cancel.[/red]")


def _select_crawl_mode():
    console.print("\n[bold cyan]Crawl Mode[/bold cyan]\n")
    console.print("[1] Crawl same-origin pages discovered from the target (default)")
    console.print("[2] Scan only the exact target URL (--no-crawl)\n")

    choice = Prompt.ask(
        "Select crawl behavior",
        choices=["1", "2"],
        default="1"
    )

    return choice == "2"


def _select_report_formats():
    console.print("\n[bold cyan]Report Output[/bold cyan]\n")
    console.print("[1] JSON + HTML reports")
    console.print("[2] JSON report only")
    console.print("[3] HTML report only\n")

    choice = Prompt.ask(
        "Select report output",
        choices=["1", "2", "3"],
        default="1"
    )

    if choice == "1":
        return "json,html"
    if choice == "2":
        return "json"
    return "html"


def _select_feature_profile(supported_feature_groups):
    console.print("\n[bold cyan]Feature Profile[/bold cyan]\n")
    console.print("[1] Standard built-in coverage (recommended)")
    console.print("[2] Core pipeline only (minimal extra checks)")
    console.print("[3] Core + Misconfig (adds security configuration checks)")
    console.print("[4] Standard coverage + Modules (includes optional external modules)")
    console.print("[5] Custom groups (advanced)\n")

    choice = Prompt.ask(
        "Select feature coverage",
        choices=["1", "2", "3", "4", "5"],
        default="1"
    )

    if choice == "1":
        return None
    if choice == "2":
        return "core"
    if choice == "3":
        return "core,misconfig"
    if choice == "4":
        return "all"

    allowed_custom = [
        group for group in supported_feature_groups
        if group not in {"default", "all"}
    ]

    console.print(
        "[dim]Advanced: enter comma-separated groups such as "
        f"{', '.join(allowed_custom)}[/dim]"
    )

    while True:
        custom = Prompt.ask("Custom feature groups", default="core").strip().lower()
        if custom in {"q", "quit", "exit"}:
            return None

        tokens = [item.strip() for item in custom.split(",") if item.strip()]
        if tokens and all(token in allowed_custom for token in tokens):
            return ",".join(tokens)

        console.print(
            "[red]Unsupported group selection. "
            f"Choose from: {', '.join(allowed_custom)}[/red]"
        )


def _summarize_feature_selection(selection):
    if not selection:
        return "standard built-in coverage"
    if selection == "core":
        return "core pipeline only"
    if selection == "core,misconfig":
        return "core + misconfig"
    if selection == "all":
        return "standard coverage + modules"
    return selection


def _render_scan_summary(config):
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold cyan")
    table.add_column()

    table.add_row("Target", config["url"])
    table.add_row("Mode", config["mode_label"])
    table.add_row("URL limit", str(config["max_urls"]))
    table.add_row("Crawl", "scan only provided URL" if config["no_crawl"] else "same-origin crawl enabled")
    table.add_row("Print findings", "yes" if config["print_findings"] else "no")
    table.add_row("Log output", "verbose" if config["verbose"] else "normal")
    table.add_row("Reports", config["report_formats"] or "disabled")
    table.add_row("Report output dir", config["out_dir"])
    table.add_row("Feature coverage", _summarize_feature_selection(config["features"]))

    console.print(
        Panel(
            table,
            title="Effective Scan Configuration",
            border_style="cyan"
        )
    )


def launch_scan_wizard(default_out_dir="reports", supported_feature_groups=None):
    supported_feature_groups = supported_feature_groups or []

    console.print(
        Panel(
            "[bold cyan]Interactive Launcher[/bold cyan]\n"
            "Configure scan options, review the final settings, then launch the stabilized scan pipeline.\n"
            "Type [bold]q[/bold] at the target prompt to cancel.",
            border_style="cyan"
        )
    )

    target = _ask_target_url()
    if not target:
        console.print("[yellow]Launcher cancelled.[/yellow]")
        return None

    mode_config = select_mode()
    if mode_config is None:
        console.print("[yellow]Launcher cancelled.[/yellow]")
        return None

    mode = mode_config["mode"]
    no_crawl = _select_crawl_mode()
    print_findings = Confirm.ask("Show findings in the terminal after the scan?", default=True)
    verbose = Confirm.ask("Show detailed validation logs and rejection reasons?", default=False)
    report_enabled = Confirm.ask("Generate report files after the scan?", default=False)

    report_formats = None
    out_dir = default_out_dir

    if report_enabled:
        report_formats = _select_report_formats()
        out_dir = Prompt.ask(
            f"Output directory for report files (default: {default_out_dir})",
            default=default_out_dir
        ).strip() or default_out_dir

    features = _select_feature_profile(supported_feature_groups)

    config = {
        "command": "scan",
        "url": target,
        "mode": mode,
        "mode_label": mode_config["mode_label"],
        "max_urls": mode_config["max_urls"],
        "crawl": not no_crawl,
        "no_crawl": no_crawl,
        "features": features,
        "enable_modules": False,
        "print_findings": print_findings,
        "verbose": verbose,
        "report": bool(report_formats),
        "report_formats": report_formats,
        "out_dir": out_dir
    }

    console.print()
    _render_scan_summary(config)
    console.print("[yellow]Note: Only scan assets you are authorized to test.[/yellow]")

    if not Confirm.ask("Start scan with this configuration?", default=True):
        console.print("[yellow]Launcher cancelled.[/yellow]")
        return None

    return argparse.Namespace(**config)
