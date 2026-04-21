# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# CLI presentation layer is stable.
# Any change must be explicitly approved.
# ==========================================

import argparse
import shutil
import textwrap
from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

MAX_TERMINAL_WIDTH = 100
console = Console(
    width=min(
        max(int(shutil.get_terminal_size(fallback=(100, 30)).columns or 100), 72),
        MAX_TERMINAL_WIDTH
    )
)
STANDARD_MODE_URL_LIMITS = {
    "quick": 10,
    "balanced": 20,
    "deep": 35,
}
DEFAULT_REGISTRY_PATH = ".sentinelhunter/run_registry.json"
DEFAULT_PROFILES_FILE = "configs/product_profiles.json"
COMPACT_TERMINAL_WIDTH = 72
BACK = object()
CANCEL = object()


def _terminal_width():
    try:
        width = int(getattr(console.size, "width", 0) or 0)
    except Exception:
        width = 80
    return width if width > 0 else 80


def _is_compact_layout():
    return _terminal_width() < COMPACT_TERMINAL_WIDTH


def _split_long_token(value, width):
    token = str(value or "")
    if len(token) <= width:
        return [token]

    parts = []
    remaining = token
    separators = ("/", "\\", "?", "&", "=", ".")
    while len(remaining) > width:
        split_at = max(
            remaining.rfind(separator, 1, width + 1)
            for separator in separators
        )
        if split_at >= 6:
            split_at += 1
        else:
            split_at = width
        parts.append(remaining[:split_at])
        remaining = remaining[split_at:]

    if remaining:
        parts.append(remaining)
    return parts


def _wrap_display_lines(value, width=None):
    wrap_width = max(int(width or (_terminal_width() - 4)), 20)
    lines = []
    for raw_line in str(value or "").splitlines() or [""]:
        if raw_line == "":
            lines.append("")
            continue
        wrapped = textwrap.wrap(
            raw_line,
            width=wrap_width,
            break_long_words=False,
            break_on_hyphens=False,
            replace_whitespace=False,
        )
        for line in wrapped or [""]:
            if len(line) > wrap_width:
                lines.extend(_split_long_token(line, wrap_width))
            else:
                lines.append(line)
    return lines


def _print_menu_option(key, label):
    wrapped = _wrap_display_lines(label, width=max(_terminal_width() - 6, 20))
    console.print(f"[{key}] {wrapped[0]}", markup=False)
    for line in wrapped[1:]:
        console.print(f"    {line}", markup=False)


def _render_message_block(title, lines, border_style="cyan"):
    panel_width = max(min(_terminal_width() - 8, MAX_TERMINAL_WIDTH - 8), 40)

    if not _is_compact_layout():
        console.print(
            Panel(
                "\n".join(
                    "\n".join(_wrap_display_lines(line, width=panel_width))
                    for line in lines
                ),
                title=title,
                border_style=border_style,
                expand=False,
            )
        )
        return

    style = "bold yellow" if border_style == "yellow" else "bold cyan"
    console.print()
    console.print(title, style=style)
    for line in lines:
        if line == "":
            console.print()
            continue
        for wrapped_line in _wrap_display_lines(line, width=max(_terminal_width() - 2, 20)):
            console.print(wrapped_line, markup=False)


def _prompt_text(prompt, default=None, **kwargs):
    value = Prompt.ask(prompt, default=default, console=console, **kwargs)
    if value is None:
        value = default if default is not None else ""
    return str(value).strip()


def _is_back(value):
    return value is BACK


def _is_cancel(value):
    return value is CANCEL


def _nav_prompt(prompt, allow_back=True):
    if allow_back:
        return f"{prompt} (b to go back, q to cancel)"
    return f"{prompt} (q to cancel)"


def _handle_nav_text(value, allow_back=True):
    value_text = str(value or "").strip()
    lowered = value_text.lower()
    if allow_back and lowered in {"b", "back"}:
        return BACK
    if lowered in {"q", "quit", "exit"}:
        return CANCEL
    return value_text


def _ask_choice(title, options, prompt, default="1", allow_back=True):
    console.print(f"\n[bold cyan]{title}[/bold cyan]\n")
    for key, label in options:
        _print_menu_option(key, label)
    if allow_back:
        console.print("[b] Back", markup=False)
    console.print("[q] Cancel", markup=False)
    console.print()
    choices = [key for key, _ in options] + ["q"]
    if allow_back:
        choices.append("b")
    value = _prompt_text(_nav_prompt(prompt, allow_back=allow_back), choices=choices, default=default)
    return _handle_nav_text(value, allow_back=allow_back)


def _ask_confirm(prompt, default=False, allow_back=True):
    choices = ["y", "n", "q"]
    if allow_back:
        choices.append("b")
    default_text = "y" if default else "n"
    value = _prompt_text(_nav_prompt(prompt, allow_back=allow_back), choices=choices, default=default_text)
    nav_value = _handle_nav_text(value, allow_back=allow_back)
    if _is_back(nav_value) or _is_cancel(nav_value):
        return nav_value
    return str(nav_value).lower().startswith("y")


def select_mode(allow_back=False, default="2"):
    choice = _ask_choice(
        "Run Mode",
        [
            ("1", "Quick - first-pass validation, up to 10 URLs"),
            ("2", "Balanced - recommended standard scan, up to 20 URLs"),
            ("3", "Deep - broader coverage, up to 35 URLs"),
            ("4", "Custom URL limit - choose behavior profile with a manual cap"),
        ],
        "Select mode",
        default=default,
        allow_back=allow_back,
    )
    if _is_back(choice):
        return BACK
    if _is_cancel(choice):
        return None

    if choice == "1":
        return {
            "mode": "quick",
            "effective_mode": "quick",
            "mode_label": "quick",
            "max_urls": STANDARD_MODE_URL_LIMITS["quick"],
            "custom_url_limit": False,
        }
    if choice == "2":
        return {
            "mode": "balanced",
            "effective_mode": "balanced",
            "mode_label": "balanced",
            "max_urls": STANDARD_MODE_URL_LIMITS["balanced"],
            "custom_url_limit": False,
        }
    if choice == "3":
        return {
            "mode": "deep",
            "effective_mode": "deep",
            "mode_label": "deep",
            "max_urls": STANDARD_MODE_URL_LIMITS["deep"],
            "custom_url_limit": False,
        }

    custom_limit = _ask_custom_url_limit(allow_back=allow_back)
    if _is_back(custom_limit):
        return BACK
    if custom_limit is None:
        return None
    custom_profile = _ask_custom_profile(allow_back=allow_back)
    if _is_back(custom_profile):
        return BACK
    if custom_profile is None:
        return None
    return {
        "mode": "custom",
        "effective_mode": custom_profile,
        "custom_profile": custom_profile,
        "mode_label": "custom URL limit",
        "max_urls": custom_limit,
        "custom_url_limit": True,
    }


def _ask_custom_url_limit(allow_back=False, default=None):
    while True:
        raw_value = _prompt_text(_nav_prompt("Custom URL limit", allow_back=allow_back), default=default)
        nav_value = _handle_nav_text(raw_value, allow_back=allow_back)
        if _is_back(nav_value):
            return BACK
        if _is_cancel(nav_value):
            return None
        raw_value = nav_value

        try:
            url_limit = int(raw_value)
        except ValueError:
            console.print("[red]Enter a positive whole number for the custom URL limit.[/red]")
            continue

        if url_limit <= 0:
            console.print("[red]Enter a positive whole number for the custom URL limit.[/red]")
            continue

        return url_limit


def _ask_custom_profile(allow_back=False, default="2"):
    choice = _ask_choice(
        "Custom Behavior Profile",
        [
            ("1", "Quick behavior"),
            ("2", "Balanced behavior"),
            ("3", "Deep behavior"),
        ],
        "Select behavior profile for custom scan",
        default=default,
        allow_back=allow_back,
    )
    if _is_back(choice):
        return BACK
    if _is_cancel(choice):
        return None
    return {
        "1": "quick",
        "2": "balanced",
        "3": "deep",
    }.get(choice, "balanced")


def _ask_target_url(prompt="Target endpoint or URL", default=None, allow_back=False):
    while True:
        default_hint = f" [current: {default}]" if default else ""
        guidance = "b to go back, q to cancel" if allow_back else "q to cancel"
        target_raw = console.input(f"{prompt}{default_hint} (http:// or https://, {guidance}): ")
        target = str(target_raw or "").strip()
        if not target and default:
            return default
        nav_value = _handle_nav_text(target, allow_back=allow_back)
        if _is_back(nav_value):
            return BACK
        if _is_cancel(nav_value):
            return None

        target = nav_value

        if target.startswith(("http://", "https://")):
            return target

        console.print(f"[red]Enter a full http:// or https:// URL, or type {'b to go back, ' if allow_back else ''}q to cancel.[/red]")


def _validate_real_target_safe_target(target):
    parsed = urlparse(str(target or "").strip())

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, "Use a full http:// or https:// endpoint URL."

    path = parsed.path or ""
    if path in ("", "/"):
        return (
            False,
            "Root or bare-domain targets are blocked because real-target-safe mode requires a narrow endpoint.",
        )

    if path.lower() in ("/home", "/index", "/index.html", "/default.aspx"):
        return (
            False,
            "Homepage-style targets are blocked because real-target-safe mode requires a specific API or page endpoint.",
        )

    return True, "accepted"


def _is_root_or_broad_target(target):
    parsed = urlparse(str(target or "").strip())
    path = parsed.path or ""
    return path in ("", "/") or path.lower() in ("/home", "/index", "/index.html", "/default.aspx")


def _requires_broad_scan_confirmation(config):
    if config.get("command") != "scan":
        return False
    if config.get("real_target_safe"):
        return False
    if config.get("no_crawl") or not config.get("crawl"):
        return False
    if not _is_root_or_broad_target(config.get("url")):
        return False

    mode = str(config.get("mode") or "").lower()
    try:
        max_urls = int(config.get("max_urls") or 0)
    except Exception:
        max_urls = 0

    return mode in ("balanced", "deep") or max_urls > STANDARD_MODE_URL_LIMITS["quick"]


def _confirm_broad_scan_scope():
    _render_message_block(
        "Broad Scan Confirmation",
        [
            "You selected a root or broad target with crawl discovery and an expanded scan strategy.",
            "This may perform active testing across multiple discovered URLs.",
            "",
            "Continue only if:",
            "- you are authorized to test the full scope",
            "- broader crawling is intended",
            "- this is not a controlled endpoint-only validation run",
        ],
        border_style="yellow",
    )
    return _ask_confirm("Proceed?", default=False)


def _render_real_target_safe_notice(target, block_reason=None):
    lines = [
        "Real-target-safe mode enforces controlled endpoint validation:",
        "- quick mode",
        "- exact target only",
        "- narrow endpoint required",
    ]
    if block_reason:
        lines.extend([
            "",
            f"Target blocked: {block_reason}",
            "",
            "Use a specific endpoint such as https://api.example.com/v1/users/123.",
        ])
    else:
        lines.extend([
            "",
            f"Accepted endpoint: {target}",
            "Incompatible choices such as deep mode and crawl discovery will not be requested.",
        ])

    _render_message_block(
        "Real-Target-Safe Restrictions",
        lines,
        border_style="yellow" if block_reason else "cyan",
    )


def _ask_path(prompt, default=None, required=True, allow_back=True):
    while True:
        value = _prompt_text(_nav_prompt(prompt, allow_back=allow_back), default=default)
        nav_value = _handle_nav_text(value, allow_back=allow_back)
        if _is_back(nav_value):
            return BACK
        if _is_cancel(nav_value):
            return None
        value = nav_value
        if value or not required:
            return value
        console.print(f"[red]A path is required, or type {'b to go back, ' if allow_back else ''}q to cancel.[/red]")


def _ask_optional_text(prompt, default=None, allow_back=True):
    value = _prompt_text(_nav_prompt(prompt, allow_back=allow_back), default=default)
    nav_value = _handle_nav_text(value, allow_back=allow_back)
    if _is_back(nav_value) or _is_cancel(nav_value):
        return nav_value
    return nav_value


def _select_crawl_mode(allow_back=False, default="1"):
    choice = _ask_choice(
        "Crawl Behavior",
        [
            ("1", "Same-origin crawl discovery"),
            ("2", "Exact target only"),
        ],
        "Select crawl behavior",
        default=default,
        allow_back=allow_back,
    )
    if _is_back(choice):
        return BACK
    if _is_cancel(choice):
        return None
    return choice == "2"


def _select_report_formats(allow_back=False, default="1"):
    choice = _ask_choice(
        "Report Output",
        [
            ("1", "JSON + HTML reports"),
            ("2", "JSON only"),
            ("3", "HTML only"),
        ],
        "Select report output",
        default=default,
        allow_back=allow_back,
    )
    if _is_back(choice):
        return BACK
    if _is_cancel(choice):
        return None

    if choice == "1":
        return "json,html"
    if choice == "2":
        return "json"
    return "html"


def _select_feature_profile(supported_feature_groups, allow_back=False, default="1"):
    choice = _ask_choice(
        "Coverage Profile",
        [
            ("1", "Standard built-in coverage"),
            ("2", "Core pipeline only"),
            ("3", "Core + misconfiguration checks"),
            ("4", "Standard coverage + optional modules"),
            ("5", "Custom groups"),
        ],
        "Select coverage",
        default=default,
        allow_back=allow_back,
    )
    if _is_back(choice):
        return BACK
    if _is_cancel(choice):
        return CANCEL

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
        "[dim]Enter comma-separated groups such as "
        f"{', '.join(allowed_custom)}[/dim]"
    )

    while True:
        custom = _prompt_text(_nav_prompt("Custom feature groups", allow_back=allow_back), default="core").lower()
        nav_value = _handle_nav_text(custom, allow_back=allow_back)
        if _is_back(nav_value):
            return BACK
        if _is_cancel(nav_value):
            return CANCEL
        custom = nav_value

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


def _base_scan_config():
    return {
        "command": "scan",
        "config": None,
        "engagement_preset": None,
        "product_profile": None,
        "profiles_file": DEFAULT_PROFILES_FILE,
        "url": None,
        "mode": None,
        "effective_mode": None,
        "custom_profile": None,
        "mode_label": None,
        "crawl": True,
        "no_crawl": False,
        "features": None,
        "max_urls": None,
        "custom_url_limit": False,
        "real_target_safe": False,
        "enable_modules": False,
        "print_findings": False,
        "verbose": False,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": False,
        "bundle_dir": "delivery_bundles",
        "registry_path": DEFAULT_REGISTRY_PATH,
        "engagement_manifest": None,
        "review_state": None,
        "pricing_tier": None,
        "service_tags": None,
        "export_zip": False,
        "auth_header": None,
        "auth_cookie": None,
        "auth_label": None,
        "bounty_mode": False,
        "bounty_header": None,
        "bounty_scope": None,
        "bounty_max_rps": None,
        "out_dir": "reports",
        "auth_context_profiles": None,
    }


def _namespace(config):
    return argparse.Namespace(**config)


def _render_run_summary(config):
    rows = [
        ("Workflow", config.get("workflow_label")),
        ("Operation", config.get("operation_label")),
    ]
    if config.get("command") == "scan":
        rows.extend([
            ("Target", config.get("url")),
            ("Manifest", config.get("engagement_manifest")),
            ("Mode", config.get("mode_label") or config.get("mode")),
            ("Behavior profile", config.get("custom_profile") if config.get("mode") == "custom" else None),
            (
                "Requested URL cap",
                f"{config.get('max_urls')} maximum" if config.get("mode") == "custom" and config.get("max_urls") is not None else None,
            ),
            ("URL cap (maximum)", None if config.get("mode") == "custom" else config.get("max_urls")),
            ("Crawl", "exact target only" if config.get("no_crawl") else "same-origin crawl enabled"),
            ("Safe mode", "enabled" if config.get("real_target_safe") else "not enabled"),
            ("Bounty Mode", "enabled" if config.get("bounty_mode") else None),
            ("Researcher header", "configured" if config.get("bounty_header") else ("not configured" if config.get("bounty_mode") else None)),
            ("Bounty scope", ", ".join(config.get("bounty_scope") or []) if config.get("bounty_scope") else None),
            ("Bounty RPS cap", config.get("bounty_max_rps")),
            ("Preset", config.get("engagement_preset")),
            ("Product profile", config.get("product_profile")),
            ("Reports", config.get("report_formats") or "disabled"),
            ("Report output", config.get("out_dir")),
            ("Delivery bundle", "enabled" if config.get("delivery_bundle") else "disabled"),
            ("Bundle output", config.get("bundle_dir") if config.get("delivery_bundle") else None),
            ("Review state", config.get("review_state")),
            ("Registry", config.get("registry_path")),
            ("Coverage", _summarize_feature_selection(config.get("features"))),
            ("Terminal findings", "yes" if config.get("print_findings") else None),
            ("Log output", "verbose" if config.get("verbose") else None),
        ])
    else:
        rows.extend([
            ("Bundle", config.get("bundle_path")),
            ("Run ID", config.get("run_id")),
            ("Registry", config.get("registry_path")),
            ("Workspace archive", config.get("archive")),
            ("Destination", config.get("destination_dir") or config.get("destination") or config.get("output")),
            ("Profiles file", config.get("profiles_file")),
        ])

    visible_rows = [
        (label, str(value))
        for label, value in rows
        if value is not None and value != ""
    ]

    if _is_compact_layout():
        console.print()
        console.print("Run Summary", style="bold cyan")
        for label, value in visible_rows:
            console.print(f"{label}:", style="bold cyan")
            for wrapped_line in _wrap_display_lines(value, width=max(_terminal_width() - 4, 20)):
                console.print(f"  {wrapped_line}", markup=False)
        return

    table = Table(show_header=False, box=None, pad_edge=False, expand=False)
    table.add_column(style="bold cyan", no_wrap=True)
    table.add_column(
        overflow="fold",
        max_width=max(min(_terminal_width() - 28, MAX_TERMINAL_WIDTH - 28), 28)
    )

    for label, value in visible_rows:
        table.add_row(label, value)

    console.print(Panel(table, title="Run Summary", border_style="cyan", expand=False))


def _confirm_or_cancel(config, prompt="Start this workflow?"):
    console.print()
    _render_run_summary(config)
    if _requires_broad_scan_confirmation(config):
        broad_confirmed = _confirm_broad_scan_scope()
        if _is_back(broad_confirmed):
            return BACK
        if _is_cancel(broad_confirmed) or not broad_confirmed:
            console.print("[yellow]Launcher cancelled.[/yellow]")
            return None
    console.print("[yellow]Run only against systems you are authorized to test or manage.[/yellow]")
    confirmed = _ask_confirm(prompt, default=False)
    if _is_back(confirmed):
        return BACK
    if _is_cancel(confirmed) or not confirmed:
        console.print("[yellow]Launcher cancelled.[/yellow]")
        return None
    console.print()
    return _namespace({key: value for key, value in config.items() if key not in {"workflow_label", "operation_label"}})


def _quick_endpoint_workflow(default_out_dir):
    state = {}
    step = 0
    while True:
        if step == 0:
            target = _ask_target_url("Specific API endpoint", default=state.get("target"), allow_back=True)
            if _is_back(target):
                return BACK
            if not target:
                return None
            state["target"] = target
            step = 1
            continue

        config = _base_scan_config()
        config.update({
            "workflow_label": "Quick Endpoint Validation",
            "url": state["target"],
            "mode": "quick",
            "mode_label": "quick endpoint validation",
            "crawl": False,
            "no_crawl": True,
            "features": "core,misconfig",
            "max_urls": 1,
            "real_target_safe": True,
            "engagement_preset": "api-endpoint-review",
            "delivery_bundle": True,
            "bundle_dir": "delivery_bundles/endpoint_validation",
            "review_state": "internal_review",
            "service_tags": "endpoint-validation,api-security",
            "out_dir": f"{default_out_dir}/endpoint_validation",
        })
        result = _confirm_or_cancel(config)
        if _is_back(result):
            step = 0
            continue
        return result


def _standard_scan_workflow(default_out_dir):
    state = {}
    step = 0
    while True:
        if step == 0:
            target = _ask_target_url("Target URL", default=state.get("target"), allow_back=True)
            if _is_back(target):
                return BACK
            if not target:
                return None
            state["target"] = target
            step = 1
            continue

        config = _base_scan_config()
        config.update({
            "workflow_label": "Standard Security Scan",
            "url": state["target"],
            "mode": "balanced",
            "mode_label": "balanced standard scan",
            "crawl": True,
            "no_crawl": False,
            "max_urls": STANDARD_MODE_URL_LIMITS["balanced"],
            "out_dir": default_out_dir,
        })
        result = _confirm_or_cancel(config)
        if _is_back(result):
            step = 0
            continue
        return result


def _client_delivery_workflow(default_out_dir):
    state = {}
    step = 0
    while True:
        if step == 0:
            target = _ask_target_url("Client-approved API endpoint", default=state.get("target"), allow_back=True)
            if _is_back(target):
                return BACK
            if not target:
                return None
            state["target"] = target
            step = 1
            continue

        config = _base_scan_config()
        config.update({
            "workflow_label": "Client Delivery Engagement",
            "url": state["target"],
            "mode": "quick",
            "mode_label": "client delivery endpoint validation",
            "crawl": False,
            "no_crawl": True,
            "max_urls": 1,
            "real_target_safe": True,
            "engagement_preset": "client-delivery",
            "product_profile": "client-handoff",
            "delivery_bundle": True,
            "bundle_dir": "delivery_bundles/client_handoff",
            "review_state": "internal_review",
            "pricing_tier": "starter",
            "service_tags": "client-handoff,bola,api-security",
            "export_zip": True,
            "out_dir": f"{default_out_dir}/client_handoff",
        })
        result = _confirm_or_cancel(config)
        if _is_back(result):
            step = 0
            continue
        return result


def _bounty_mode_workflow(default_out_dir):
    state = {
        "out_dir": default_out_dir,
        "bounty_max_rps": 3.0,
    }
    step = 0
    while True:
        if step == 0:
            target = _ask_target_url(
                "Bounty/VDP target endpoint",
                default=state.get("target"),
                allow_back=True,
            )
            if _is_back(target):
                return BACK
            if target is None:
                return None
            state["target"] = target
            safe_target_ok, safe_target_reason = _validate_real_target_safe_target(target)
            if not safe_target_ok:
                _render_real_target_safe_notice(target, block_reason=safe_target_reason)
                return None
            _render_real_target_safe_notice(target)
            step = 1
            continue

        if step == 1:
            researcher_header = _ask_optional_text(
                "Researcher header (Name: value, blank if not required)",
                default=state.get("researcher_header"),
                allow_back=True,
            )
            if _is_back(researcher_header):
                step = 0
                continue
            if _is_cancel(researcher_header):
                return None
            state["researcher_header"] = researcher_header
            step = 2
            continue

        if step == 2:
            scope_rules = _ask_optional_text(
                "Allowed bounty scope rules (comma-separated, blank for none)",
                default=state.get("scope_rules"),
                allow_back=True,
            )
            if _is_back(scope_rules):
                step = 1
                continue
            if _is_cancel(scope_rules):
                return None
            state["scope_rules"] = scope_rules
            step = 3
            continue

        scope_items = [
            item.strip()
            for item in str(state.get("scope_rules") or "").split(",")
            if item.strip()
        ]
        config = _base_scan_config()
        config.update({
            "workflow_label": "Bounty / VDP Endpoint Validation",
            "url": state["target"],
            "mode": "quick",
            "mode_label": "bounty-safe quick validation",
            "crawl": False,
            "no_crawl": True,
            "features": "core,auth,misconfig",
            "max_urls": 1,
            "real_target_safe": True,
            "bounty_mode": True,
            "bounty_header": [state["researcher_header"]] if state.get("researcher_header") else None,
            "bounty_scope": scope_items or None,
            "bounty_max_rps": state.get("bounty_max_rps"),
            "engagement_preset": "bounty-safe",
            "delivery_bundle": True,
            "bundle_dir": "delivery_bundles/bounty_mode",
            "out_dir": state.get("out_dir") or default_out_dir,
            "review_state": "internal_review",
            "export_zip": True,
        })
        result = _confirm_or_cancel(config, prompt="Start bounty-safe endpoint validation?")
        if _is_back(result):
            step = 2
            continue
        return result


def _manifest_workflow(default_out_dir):
    state = {"manifest_path": "configs/engagement_manifest.example.json"}
    step = 0
    while True:
        if step == 0:
            manifest_path = _ask_path(
                "Engagement manifest path",
                default=state.get("manifest_path"),
                allow_back=True,
            )
            if _is_back(manifest_path):
                return BACK
            if not manifest_path:
                return None
            state["manifest_path"] = manifest_path
            step = 1
            continue

        config = _base_scan_config()
        config.update({
            "workflow_label": "Manifest-Based Engagement",
            "engagement_manifest": state["manifest_path"],
            "mode": "quick",
            "mode_label": "manifest-driven safe endpoint validation",
            "crawl": False,
            "no_crawl": True,
            "max_urls": 1,
            "real_target_safe": True,
            "delivery_bundle": True,
            "bundle_dir": "delivery_bundles/manifest_engagement",
            "export_zip": True,
            "out_dir": f"{default_out_dir}/manifest_engagement",
        })
        result = _confirm_or_cancel(config)
        if _is_back(result):
            step = 0
            continue
        return result


def _advanced_custom_workflow(default_out_dir, supported_feature_groups):
    state = {
        "out_dir": default_out_dir,
        "report_enabled": True,
        "report_formats": "json,html",
        "delivery_bundle": False,
        "export_zip": False,
        "review_state": None,
        "features": None,
        "print_findings": False,
        "verbose": False,
    }
    step = 0

    while True:
        if step == 0:
            target = _ask_target_url("Target URL", default=state.get("target"), allow_back=True)
            if _is_back(target):
                return BACK
            if not target:
                return None
            state["target"] = target
            step = 1
            continue

        if step == 1:
            real_target_safe = _ask_confirm("Enable real-target-safe endpoint guardrails?", default=state.get("real_target_safe", False))
            if _is_back(real_target_safe):
                step = 0
                continue
            if _is_cancel(real_target_safe):
                return None
            state["real_target_safe"] = real_target_safe
            if real_target_safe:
                safe_target_ok, safe_target_reason = _validate_real_target_safe_target(state["target"])
                if not safe_target_ok:
                    _render_real_target_safe_notice(state["target"], block_reason=safe_target_reason)
                    return None
                _render_real_target_safe_notice(state["target"])
                state["no_crawl"] = True
                state["mode_config"] = {
                    "mode": "quick",
                    "mode_label": "quick (real-target-safe)",
                    "max_urls": 1,
                }
                step = 4
            else:
                step = 2
            continue

        if step == 2:
            mode_config = select_mode(allow_back=True)
            if _is_back(mode_config):
                step = 1
                continue
            if mode_config is None:
                return None
            state["mode_config"] = mode_config
            step = 3
            continue

        if step == 3:
            no_crawl = _select_crawl_mode(allow_back=True, default="2" if state.get("no_crawl") else "1")
            if _is_back(no_crawl):
                step = 2
                continue
            if no_crawl is None:
                return None
            state["no_crawl"] = no_crawl
            step = 4
            continue

        if step == 4:
            report_enabled = _ask_confirm("Generate JSON/HTML report files?", default=state.get("report_enabled", True))
            if _is_back(report_enabled):
                step = 1 if state.get("real_target_safe") else 3
                continue
            if _is_cancel(report_enabled):
                return None
            state["report_enabled"] = report_enabled
            if not report_enabled:
                state["report_formats"] = None
                state["delivery_bundle"] = False
                state["export_zip"] = False
                state["review_state"] = None
                step = 10
            else:
                step = 5
            continue

        if step == 5:
            report_formats = _select_report_formats(allow_back=True)
            if _is_back(report_formats):
                step = 4
                continue
            if report_formats is None:
                return None
            state["report_formats"] = report_formats
            step = 6
            continue

        if step == 6:
            out_dir = _ask_path("Report output directory", default=state.get("out_dir") or default_out_dir, required=False)
            if _is_back(out_dir):
                step = 5
                continue
            if out_dir is None:
                return None
            state["out_dir"] = out_dir or default_out_dir
            step = 7
            continue

        if step == 7:
            delivery_bundle = _ask_confirm("Create a service delivery bundle?", default=state.get("delivery_bundle", False))
            if _is_back(delivery_bundle):
                step = 6
                continue
            if _is_cancel(delivery_bundle):
                return None
            state["delivery_bundle"] = delivery_bundle
            if delivery_bundle:
                step = 8
            else:
                state["export_zip"] = False
                state["review_state"] = None
                step = 10
            continue

        if step == 8:
            export_zip = _ask_confirm("Also export the bundle as a zip archive?", default=state.get("export_zip", False))
            if _is_back(export_zip):
                step = 7
                continue
            if _is_cancel(export_zip):
                return None
            state["export_zip"] = export_zip
            step = 9
            continue

        if step == 9:
            review_state = _ask_choice(
                "Review State",
                [
                    ("1", "internal_review"),
                    ("2", "approved_for_client"),
                    ("3", "on_hold"),
                ],
                "Select review state",
                default="1",
                allow_back=True,
            )
            if _is_back(review_state):
                step = 8
                continue
            if _is_cancel(review_state):
                return None
            state["review_state"] = {
                "1": "internal_review",
                "2": "approved_for_client",
                "3": "on_hold",
            }[review_state]
            step = 10
            continue

        if step == 10:
            features = _select_feature_profile(supported_feature_groups, allow_back=True)
            if _is_back(features):
                step = 7 if state.get("report_enabled") else 4
                continue
            if _is_cancel(features):
                return None
            state["features"] = features
            step = 11
            continue

        if step == 11:
            print_findings = _ask_confirm("Print findings in the terminal?", default=state.get("print_findings", False))
            if _is_back(print_findings):
                step = 10
                continue
            if _is_cancel(print_findings):
                return None
            state["print_findings"] = print_findings
            step = 12
            continue

        if step == 12:
            verbose = _ask_confirm("Use verbose validation logging?", default=state.get("verbose", False))
            if _is_back(verbose):
                step = 11
                continue
            if _is_cancel(verbose):
                return None
            state["verbose"] = verbose
            step = 13
            continue

        mode_config = state["mode_config"]
        no_crawl = state.get("no_crawl", False)
        config = _base_scan_config()
        config.update({
            "workflow_label": "Advanced Custom Scan",
            "url": state["target"],
            "mode": mode_config["mode"],
            "effective_mode": mode_config.get("effective_mode") or mode_config["mode"],
            "custom_profile": mode_config.get("custom_profile"),
            "mode_label": mode_config["mode_label"],
            "crawl": not no_crawl,
            "no_crawl": no_crawl,
            "features": state.get("features"),
            "max_urls": mode_config["max_urls"],
            "custom_url_limit": bool(mode_config.get("custom_url_limit")),
            "real_target_safe": state.get("real_target_safe", False),
            "print_findings": state.get("print_findings", False),
            "verbose": state.get("verbose", False),
            "report": bool(state.get("report_formats")),
            "report_formats": state.get("report_formats"),
            "delivery_bundle": state.get("delivery_bundle", False),
            "review_state": state.get("review_state"),
            "export_zip": state.get("export_zip", False),
            "out_dir": state.get("out_dir") or default_out_dir,
        })
        result = _confirm_or_cancel(config)
        if _is_back(result):
            step = 12
            continue
        return result


def _bundle_workspace_workflow():
    state = {}
    step = 0

    while True:
        if step == 0:
            choice = _ask_choice(
                "Bundle / Workspace Operations",
                [
                    ("1", "Inspect delivery bundle"),
                    ("2", "Export portable workspace"),
                    ("3", "Import portable workspace"),
                    ("4", "Inspect portable workspace"),
                ],
                "Select operation",
                default=state.get("choice", "1"),
                allow_back=True,
            )
            if _is_back(choice):
                return BACK
            if _is_cancel(choice):
                return None
            state["choice"] = choice
            step = 1
            continue

        if state["choice"] == "1":
            if step == 1:
                bundle_path = _ask_path("Delivery bundle path", default=state.get("bundle_path"))
                if _is_back(bundle_path):
                    step = 0
                    continue
                if not bundle_path:
                    return None
                state["bundle_path"] = bundle_path
                step = 2
                continue

            config = {
                "workflow_label": "Bundle / Workspace Operations",
                "operation_label": "Inspect delivery bundle",
                "command": "bundle",
                "bundle_command": "inspect",
                "bundle_path": state["bundle_path"],
            }
            result = _confirm_or_cancel(config, prompt="Run bundle inspection?")
            if _is_back(result):
                step = 1
                continue
            return result

        if state["choice"] == "2":
            if step == 1:
                archive = _ask_path("Workspace archive output", default=state.get("archive") or ".sentinelhunter/workspace_export.zip")
                if _is_back(archive):
                    step = 0
                    continue
                if not archive:
                    return None
                state["archive"] = archive
                step = 2
                continue

            if step == 2:
                registry_path = _ask_path("Registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 1
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 3
                continue

            if step == 3:
                run_ids_raw = _prompt_text(_nav_prompt("Run IDs to export (comma-separated, blank for all)"), default=state.get("run_ids_raw", ""))
                nav_value = _handle_nav_text(run_ids_raw)
                if _is_back(nav_value):
                    step = 2
                    continue
                if _is_cancel(nav_value):
                    return None
                state["run_ids_raw"] = nav_value
                state["run_id"] = [item.strip() for item in nav_value.split(",") if item.strip()]
                step = 4
                continue

            config = {
                "workflow_label": "Bundle / Workspace Operations",
                "operation_label": "Export portable workspace",
                "command": "workspace",
                "workspace_command": "export",
                "archive": state["archive"],
                "registry_path": state["registry_path"],
                "run_id": state.get("run_id", []),
                "review_state": None,
                "preset": None,
                "target": None,
                "delivery_ready": None,
                "include_archived": False,
            }
            result = _confirm_or_cancel(config, prompt="Export workspace?")
            if _is_back(result):
                step = 3
                continue
            return result

        if state["choice"] == "3":
            if step == 1:
                archive = _ask_path("Workspace archive to import", default=state.get("archive"))
                if _is_back(archive):
                    step = 0
                    continue
                if not archive:
                    return None
                state["archive"] = archive
                step = 2
                continue

            if step == 2:
                destination_dir = _ask_path("Import destination directory", default=state.get("destination_dir") or "imported_workspaces")
                if _is_back(destination_dir):
                    step = 1
                    continue
                if not destination_dir:
                    return None
                state["destination_dir"] = destination_dir
                step = 3
                continue

            if step == 3:
                registry_path = _ask_path("Destination registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 2
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 4
                continue

            config = {
                "workflow_label": "Bundle / Workspace Operations",
                "operation_label": "Import portable workspace",
                "command": "workspace",
                "workspace_command": "import",
                "archive": state["archive"],
                "destination_dir": state["destination_dir"],
                "registry_path": state["registry_path"],
            }
            result = _confirm_or_cancel(config, prompt="Import workspace?")
            if _is_back(result):
                step = 3
                continue
            return result

        if step == 1:
            archive = _ask_path("Workspace archive to inspect", default=state.get("archive"))
            if _is_back(archive):
                step = 0
                continue
            if not archive:
                return None
            state["archive"] = archive
            step = 2
            continue

        config = {
            "workflow_label": "Bundle / Workspace Operations",
            "operation_label": "Inspect portable workspace",
            "command": "workspace",
            "workspace_command": "inspect",
            "archive": state["archive"],
        }
        result = _confirm_or_cancel(config, prompt="Inspect workspace?")
        if _is_back(result):
            step = 1
            continue
        return result


def _run_registry_workflow():
    state = {}
    step = 0

    while True:
        if step == 0:
            choice = _ask_choice(
                "Run Registry Operations",
                [
                    ("1", "List runs"),
                    ("2", "List runs with filters"),
                    ("3", "Show run detail"),
                    ("4", "Export registry metadata"),
                    ("5", "Import registry metadata"),
                    ("6", "Generate local run index"),
                    ("7", "Review cleanup candidates"),
                    ("8", "List product profiles"),
                ],
                "Select operation",
                default=state.get("choice", "1"),
                allow_back=True,
            )
            if _is_back(choice):
                return BACK
            if _is_cancel(choice):
                return None
            state["choice"] = choice
            step = 1
            continue

        if state["choice"] in {"1", "2"}:
            filtered = state["choice"] == "2"
            if step == 1:
                registry_path = _ask_path("Registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 0
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 2 if filtered else 7
                continue

            if filtered and step in {2, 3, 4, 5}:
                filter_fields = {
                    2: ("review_state", "Review state filter"),
                    3: ("preset", "Preset filter"),
                    4: ("target", "Target contains filter"),
                    5: ("delivery_ready", "Delivery ready filter (true/false/blank)"),
                }
                key, prompt = filter_fields[step]
                raw_value = _prompt_text(_nav_prompt(prompt), default=state.get(key, ""))
                nav_value = _handle_nav_text(raw_value)
                if _is_back(nav_value):
                    step -= 1
                    continue
                if _is_cancel(nav_value):
                    return None
                state[key] = nav_value or None
                step += 1
                continue

            if filtered and step == 6:
                include_archived = _ask_confirm("Include archived runs?", default=state.get("include_archived", False))
                if _is_back(include_archived):
                    step = 5
                    continue
                if _is_cancel(include_archived):
                    return None
                state["include_archived"] = include_archived
                step = 7
                continue

            config = {
                "workflow_label": "Run Registry Operations",
                "operation_label": "List runs" if not filtered else "List filtered runs",
                "command": "runs",
                "runs_command": "list",
                "registry_path": state["registry_path"],
                "review_state": state.get("review_state") if filtered else None,
                "preset": state.get("preset") if filtered else None,
                "target": state.get("target") if filtered else None,
                "delivery_ready": state.get("delivery_ready") if filtered else None,
                "include_archived": state.get("include_archived", False) if filtered else False,
            }
            result = _confirm_or_cancel(config, prompt="List runs?")
            if _is_back(result):
                step = 6 if filtered else 1
                continue
            return result

        if state["choice"] == "3":
            if step == 1:
                run_id = _prompt_text(_nav_prompt("Run ID"), default=state.get("run_id", ""))
                nav_value = _handle_nav_text(run_id)
                if _is_back(nav_value):
                    step = 0
                    continue
                if _is_cancel(nav_value):
                    return None
                if not nav_value:
                    console.print("[red]A run ID is required, or type b to go back, q to cancel.[/red]")
                    continue
                state["run_id"] = nav_value
                step = 2
                continue

            if step == 2:
                registry_path = _ask_path("Registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 1
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 3
                continue

            config = {
                "workflow_label": "Run Registry Operations",
                "operation_label": "Show run detail",
                "command": "runs",
                "runs_command": "detail",
                "run_id": state["run_id"],
                "registry_path": state["registry_path"],
            }
            result = _confirm_or_cancel(config, prompt="Show run detail?")
            if _is_back(result):
                step = 2
                continue
            return result

        if state["choice"] == "4":
            if step == 1:
                destination = _ask_path("Export destination", default=state.get("destination") or ".sentinelhunter/run_registry_export.json")
                if _is_back(destination):
                    step = 0
                    continue
                if not destination:
                    return None
                state["destination"] = destination
                step = 2
                continue

            if step == 2:
                registry_path = _ask_path("Registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 1
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 3
                continue

            config = {
                "workflow_label": "Run Registry Operations",
                "operation_label": "Export registry metadata",
                "command": "runs",
                "runs_command": "export",
                "destination": state["destination"],
                "registry_path": state["registry_path"],
                "review_state": None,
                "preset": None,
                "target": None,
                "delivery_ready": None,
                "include_archived": False,
            }
            result = _confirm_or_cancel(config, prompt="Export registry metadata?")
            if _is_back(result):
                step = 2
                continue
            return result

        if state["choice"] == "5":
            if step == 1:
                source = _ask_path("Registry export to import", default=state.get("source"))
                if _is_back(source):
                    step = 0
                    continue
                if not source:
                    return None
                state["source"] = source
                step = 2
                continue

            if step == 2:
                registry_path = _ask_path("Destination registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 1
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 3
                continue

            config = {
                "workflow_label": "Run Registry Operations",
                "operation_label": "Import registry metadata",
                "command": "runs",
                "runs_command": "import",
                "source": state["source"],
                "registry_path": state["registry_path"],
            }
            result = _confirm_or_cancel(config, prompt="Import registry metadata?")
            if _is_back(result):
                step = 2
                continue
            return result

        if state["choice"] == "6":
            if step == 1:
                registry_path = _ask_path("Registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 0
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 2
                continue

            if step == 2:
                output = _ask_path("Dashboard output", default=state.get("output") or ".sentinelhunter/run_index.html")
                if _is_back(output):
                    step = 1
                    continue
                if not output:
                    return None
                state["output"] = output
                step = 3
                continue

            if step == 3:
                limit_raw = _prompt_text(_nav_prompt("Maximum runs to include"), default=str(state.get("limit", 50)))
                nav_value = _handle_nav_text(limit_raw)
                if _is_back(nav_value):
                    step = 2
                    continue
                if _is_cancel(nav_value):
                    return None
                try:
                    state["limit"] = int(nav_value or "50")
                except ValueError:
                    console.print("[red]Enter a positive whole number for the run limit.[/red]")
                    continue
                step = 4
                continue

            config = {
                "workflow_label": "Run Registry Operations",
                "operation_label": "Generate local run index",
                "command": "runs",
                "runs_command": "dashboard",
                "registry_path": state["registry_path"],
                "output": state["output"],
                "limit": state.get("limit", 50),
            }
            result = _confirm_or_cancel(config, prompt="Generate run index?")
            if _is_back(result):
                step = 3
                continue
            return result

        if state["choice"] == "7":
            if step == 1:
                registry_path = _ask_path("Registry path", default=state.get("registry_path") or DEFAULT_REGISTRY_PATH)
                if _is_back(registry_path):
                    step = 0
                    continue
                if not registry_path:
                    return None
                state["registry_path"] = registry_path
                step = 2
                continue

            if step == 2:
                older_raw = _prompt_text(_nav_prompt("Older than days"), default=str(state.get("older_than_days", 30)))
                nav_value = _handle_nav_text(older_raw)
                if _is_back(nav_value):
                    step = 1
                    continue
                if _is_cancel(nav_value):
                    return None
                try:
                    state["older_than_days"] = int(nav_value or "30")
                except ValueError:
                    console.print("[red]Enter a positive whole number of days.[/red]")
                    continue
                step = 3
                continue

            if step in {3, 4}:
                key, prompt = (
                    ("review_state", "Review state filter")
                    if step == 3
                    else ("delivery_ready", "Delivery ready filter (true/false/blank)")
                )
                raw_value = _prompt_text(_nav_prompt(prompt), default=state.get(key, ""))
                nav_value = _handle_nav_text(raw_value)
                if _is_back(nav_value):
                    step -= 1
                    continue
                if _is_cancel(nav_value):
                    return None
                state[key] = nav_value or None
                step += 1
                continue

            if step == 5:
                mark_archived = _ask_confirm("Mark candidates archived? No files are deleted.", default=state.get("mark_archived", False))
                if _is_back(mark_archived):
                    step = 4
                    continue
                if _is_cancel(mark_archived):
                    return None
                state["mark_archived"] = mark_archived
                step = 6
                continue

            config = {
                "workflow_label": "Run Registry Operations",
                "operation_label": "Review cleanup candidates",
                "command": "runs",
                "runs_command": "cleanup",
                "registry_path": state["registry_path"],
                "older_than_days": state.get("older_than_days", 30),
                "review_state": state.get("review_state"),
                "delivery_ready": state.get("delivery_ready"),
                "mark_archived": state.get("mark_archived", False),
            }
            result = _confirm_or_cancel(config, prompt="Run cleanup review?")
            if _is_back(result):
                step = 5
                continue
            return result

        if step == 1:
            profiles_file = _ask_path("Product profiles file", default=state.get("profiles_file") or DEFAULT_PROFILES_FILE)
            if _is_back(profiles_file):
                step = 0
                continue
            if not profiles_file:
                return None
            state["profiles_file"] = profiles_file
            step = 2
            continue

        config = {
            "workflow_label": "Run Registry Operations",
            "operation_label": "List product profiles",
            "command": "runs",
            "runs_command": "profiles",
            "profiles_file": state["profiles_file"],
        }
        result = _confirm_or_cancel(config, prompt="List product profiles?")
        if _is_back(result):
            step = 1
            continue
        return result


def launch_scan_wizard(default_out_dir="reports", supported_feature_groups=None):
    supported_feature_groups = supported_feature_groups or []

    _render_message_block(
        "SentinelHunter Operations Console",
        [
            "Choose a workflow. SentinelHunter will apply safe defaults and show a concise run summary.",
            "Type b to go back or q to cancel where shown.",
        ],
        border_style="cyan",
    )

    while True:
        choice = _ask_choice(
            "Workflow",
            [
                ("1", "Quick Endpoint Validation"),
                ("2", "Standard Security Scan"),
                ("3", "Client Delivery Engagement"),
                ("4", "Manifest-Based Engagement"),
                ("5", "Bundle / Workspace Operations"),
                ("6", "Run Registry Operations"),
                ("7", "Advanced Custom Scan"),
                ("8", "Bounty / VDP Endpoint Validation"),
            ],
            "Select workflow",
            default="1",
            allow_back=False,
        )
        if _is_cancel(choice):
            return None

        if choice == "1":
            result = _quick_endpoint_workflow(default_out_dir)
        elif choice == "2":
            result = _standard_scan_workflow(default_out_dir)
        elif choice == "3":
            result = _client_delivery_workflow(default_out_dir)
        elif choice == "4":
            result = _manifest_workflow(default_out_dir)
        elif choice == "5":
            result = _bundle_workspace_workflow()
        elif choice == "6":
            result = _run_registry_workflow()
        elif choice == "7":
            result = _advanced_custom_workflow(default_out_dir, supported_feature_groups)
        else:
            result = _bounty_mode_workflow(default_out_dir)

        if _is_back(result):
            continue
        return result
