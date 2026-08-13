import argparse
import inspect
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse, urldefrag

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.license_gate import enforce_license_before_scan
from core.license_manager import LicenseManager
from core.scan_controller import (
    MODE_URL_LIMITS,
    ScanController,
    _auth_validation_decision,
    _filter_reportable_findings,
)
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
    "balanced: recommended general-purpose scan, crawl depth 2, scans up to 20 URLs.\n"
    "deep: broader, slower scan with additional payload paths, crawl depth 4, scans up to 35 URLs.\n"
    "custom: manual URL cap with --custom-profile behavior."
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
CUSTOM_PROFILE_CHOICES = {"quick", "balanced", "deep"}
BOUNTY_SAFE_MAX_RPS = 3.0
ENGAGEMENT_PRESETS = {
    "auth-validation": {
        "mode": "balanced",
        "no_crawl": False,
        "max_urls": 20,
        "features": "default",
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
    },
    "client-delivery": {
        "mode": "quick",
        "real_target_safe": True,
        "no_crawl": True,
        "max_urls": 1,
        "features": "default",
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
    },
    "local-lab": {
        "mode": "quick",
        "no_crawl": True,
        "max_urls": 1,
        "features": "core",
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": False,
    },
    "api-endpoint-review": {
        "mode": "quick",
        "real_target_safe": True,
        "no_crawl": True,
        "max_urls": 1,
        "features": "core,misconfig",
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
    },
    "bounty-safe": {
        "mode": "quick",
        "real_target_safe": True,
        "bounty_mode": True,
        "no_crawl": True,
        "max_urls": 1,
        "features": "core,auth,misconfig",
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
    },
}
ENGAGEMENT_PRESET_HELP = (
    "Repeatable service workflow preset. Supported values: "
    + ", ".join(sorted(ENGAGEMENT_PRESETS))
)
RESULTS_CONSOLE = Console()
ID_SEGMENT_RE = re.compile(r"^\d+$")
UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE
)
HEX_TOKEN_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
COOKIE_ATTRIBUTE_NAMES = {
    "path",
    "domain",
    "expires",
    "max-age",
    "secure",
    "httponly",
    "samesite"
}
AUTH_DIFF_FINDING_TYPES = {
    "auth_bypass",
    "idor_possible",
    "privilege_escalation"
}
NARROW_TERMINAL_WIDTH = 100
WIDE_TERMINAL_WIDTH = 150


def _should_suppress_banner(argv):
    return (
        len(argv) >= 4 and
        argv[1] == "license" and
        argv[2] in ("issue-dev", "issue-tester", "issue-paid") and
        "--plain" in argv[3:]
    )


def parse_csv_arg(raw_value):
    return [
        item.strip().lower()
        for item in str(raw_value or "").split(",")
        if item.strip()
    ]


def resolve_engagement_preset(raw_name):
    if not raw_name:
        return None, {}

    preset_name = str(raw_name or "").strip().lower().replace("_", "-")
    if preset_name not in ENGAGEMENT_PRESETS:
        allowed = ", ".join(sorted(ENGAGEMENT_PRESETS))
        raise ValueError(f"Unknown engagement preset '{raw_name}'. Supported presets: {allowed}.")

    return preset_name, dict(ENGAGEMENT_PRESETS[preset_name])


def apply_engagement_preset(args, raw_name):
    preset_name, preset = resolve_engagement_preset(raw_name)
    if not preset_name:
        return args

    args.engagement_preset = preset_name

    if preset.get("real_target_safe"):
        args.real_target_safe = True

    if preset.get("bounty_mode"):
        args.bounty_mode = True

    if not getattr(args, "mode", None) and preset.get("mode"):
        args.mode = str(preset.get("mode")).lower()

    if getattr(args, "max_urls", None) is None and preset.get("max_urls") is not None:
        args.max_urls = int(preset.get("max_urls"))

    if not getattr(args, "features", None) and preset.get("features"):
        args.features = str(preset.get("features"))

    if not getattr(args, "report", False) and preset.get("report") is not None:
        args.report = bool(preset.get("report"))

    if not getattr(args, "report_formats", None) and preset.get("report_formats"):
        args.report_formats = str(preset.get("report_formats"))

    if not getattr(args, "delivery_bundle", False) and preset.get("delivery_bundle") is not None:
        args.delivery_bundle = bool(preset.get("delivery_bundle"))

    if getattr(args, "bounty_max_rps", None) is None and preset.get("bounty_max_rps") is not None:
        args.bounty_max_rps = float(preset.get("bounty_max_rps"))

    if not getattr(args, "crawl", False) and not getattr(args, "no_crawl", False):
        if preset.get("no_crawl") is not None:
            args.no_crawl = bool(preset.get("no_crawl"))
            args.crawl = not args.no_crawl
        elif preset.get("crawl") is not None:
            args.crawl = bool(preset.get("crawl"))
            args.no_crawl = not args.crawl

    return args


def apply_product_profile(args, profile):
    if not isinstance(profile, dict):
        return args

    if profile.get("name"):
        args.product_profile = str(profile.get("name"))

    if not getattr(args, "engagement_preset", None):
        preset_value = profile.get("engagement_preset") or profile.get("preset")
        if preset_value:
            args.engagement_preset = str(preset_value)

    if not getattr(args, "review_state", None) and profile.get("review_state"):
        args.review_state = str(profile.get("review_state"))

    if not getattr(args, "pricing_tier", None) and profile.get("pricing_tier"):
        args.pricing_tier = str(profile.get("pricing_tier"))

    if not getattr(args, "service_tags", None) and profile.get("service_tags"):
        service_tags = profile.get("service_tags")
        args.service_tags = (
            ",".join(str(item) for item in service_tags)
            if isinstance(service_tags, list)
            else str(service_tags)
        )

    if getattr(args, "out_dir", "reports") == "reports" and profile.get("out_dir"):
        args.out_dir = str(profile.get("out_dir"))

    if getattr(args, "bundle_dir", "delivery_bundles") == "delivery_bundles" and profile.get("bundle_dir"):
        args.bundle_dir = str(profile.get("bundle_dir"))

    if getattr(args, "registry_path", ".sentinelhunter/run_registry.json") == ".sentinelhunter/run_registry.json" and profile.get("registry_path"):
        args.registry_path = str(profile.get("registry_path"))

    if not getattr(args, "delivery_bundle", False) and profile.get("delivery_bundle") is not None:
        args.delivery_bundle = bool(profile.get("delivery_bundle"))

    if not getattr(args, "export_zip", False) and profile.get("export_zip") is not None:
        args.export_zip = bool(profile.get("export_zip"))

    if not getattr(args, "real_target_safe", False) and profile.get("real_target_safe") is not None:
        args.real_target_safe = bool(profile.get("real_target_safe"))

    if not getattr(args, "bounty_mode", False) and profile.get("bounty_mode") is not None:
        args.bounty_mode = bool(profile.get("bounty_mode"))

    if not getattr(args, "bounty_header", None) and profile.get("bounty_header"):
        args.bounty_header = _config_auth_headers(profile.get("bounty_header"))

    if not getattr(args, "bounty_scope", None) and profile.get("bounty_scope"):
        args.bounty_scope = [str(item) for item in _config_list(profile.get("bounty_scope")) if str(item or "").strip()]

    if getattr(args, "bounty_max_rps", None) is None and profile.get("bounty_max_rps") is not None:
        args.bounty_max_rps = float(profile.get("bounty_max_rps"))

    return args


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


def resolve_auth_headers(raw_values):
    headers = {}

    for raw_value in list(raw_values or []):
        header_line = str(raw_value or "").strip()

        if not header_line:
            continue

        if ":" not in header_line:
            raise ValueError(
                "Invalid auth header. Use 'Header-Name: value'."
            )

        name, value = header_line.split(":", 1)
        name = name.strip()
        value = value.strip()

        if not name or not value:
            raise ValueError(
                "Invalid auth header. Use 'Header-Name: value'."
            )

        headers[name] = value

    return headers


def resolve_auth_cookies(raw_values):
    cookies = {}

    for raw_value in list(raw_values or []):
        cookie_line = str(raw_value or "").strip()

        if not cookie_line:
            continue

        if cookie_line.lower().startswith("cookie:"):
            cookie_line = cookie_line.split(":", 1)[1].strip()

        valid_cookie_found = False

        for part in cookie_line.split(";"):
            segment = part.strip()

            if not segment or "=" not in segment:
                continue

            name, value = segment.split("=", 1)
            name = name.strip()
            value = value.strip()

            if not name or name.lower() in COOKIE_ATTRIBUTE_NAMES:
                continue

            cookies[name] = value
            valid_cookie_found = True

        if not valid_cookie_found:
            raise ValueError(
                "Invalid auth cookie. Use 'name=value' or 'Cookie: name=value; other=value'."
            )

    return cookies


def build_cli_auth_context_profiles(user_a_cookie=None, user_b_cookie=None):
    user_a_cookie = str(user_a_cookie or "").strip()
    user_b_cookie = str(user_b_cookie or "").strip()

    if not user_a_cookie and not user_b_cookie:
        return None

    if not user_a_cookie or not user_b_cookie:
        raise ValueError("--user-a-cookie and --user-b-cookie must be provided together.")

    return {
        "user_a": {
            "label": "Authenticated (User A)",
            "cookies": resolve_auth_cookies([user_a_cookie]),
        },
        "user_b": {
            "label": "Authenticated (User B)",
            "cookies": resolve_auth_cookies([user_b_cookie]),
        },
    }


def _coerce_config_bool(value):
    if isinstance(value, bool):
        return value

    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("1", "true", "yes", "on"):
            return True
        if normalized in ("0", "false", "no", "off"):
            return False

    return bool(value)


def _config_list(value):
    if value in (None, "", []):
        return []

    if isinstance(value, (list, tuple, set)):
        return [item for item in value if item not in (None, "")]

    return [value]


def _config_auth_headers(value):
    if not value:
        return []

    if isinstance(value, dict):
        return [
            f"{name}: {header_value}"
            for name, header_value in value.items()
            if str(name or "").strip() and str(header_value or "").strip()
        ]

    return [str(item) for item in _config_list(value) if str(item or "").strip()]


def _config_auth_cookies(value):
    if not value:
        return []

    if isinstance(value, dict):
        return [
            f"{name}={cookie_value}"
            for name, cookie_value in value.items()
            if str(name or "").strip() and str(cookie_value or "").strip()
        ]

    return [str(item) for item in _config_list(value) if str(item or "").strip()]


def _resolve_config_path(config_path, raw_path):
    path = Path(str(raw_path or "")).expanduser()

    if path.is_absolute():
        return path

    return (Path(config_path).resolve().parent / path).resolve()


def _cookie_string_to_mapping(cookie_value):
    cookie_map = {}

    for chunk in str(cookie_value or "").split(";"):
        part = str(chunk or "").strip()

        if not part or "=" not in part:
            continue

        name, value = part.split("=", 1)
        name = str(name or "").strip()

        if name:
            cookie_map[name] = str(value or "").strip()

    return cookie_map


def _normalize_auth_context_profile(raw_profile, config_path=None):
    if not isinstance(raw_profile, dict):
        return {}

    profile = dict(raw_profile or {})

    if profile.get("file") and config_path:
        profile_path = _resolve_config_path(config_path, profile.get("file"))
        with profile_path.open("r", encoding="utf-8") as handle:
            loaded_profile = json.load(handle)

        if not isinstance(loaded_profile, dict):
            raise ValueError(f"Auth context file must contain a JSON object: {profile_path}")

        profile = dict(loaded_profile)

    normalized = {}
    headers = {
        str(name): str(value)
        for name, value in dict(profile.get("headers") or {}).items()
        if str(name or "").strip() and value not in (None, "")
    }
    authorization = str(profile.get("authorization") or "").strip()
    token_value = str(profile.get("token") or "").strip()

    if not authorization and token_value:
        authorization = f"Bearer {token_value}"

    if not authorization:
        for name, value in list(headers.items()):
            if str(name or "").strip().lower() == "authorization":
                authorization = str(value or "").strip()
                headers.pop(name, None)
                break

    if authorization:
        normalized["authorization"] = authorization

    if headers:
        normalized["headers"] = headers

    cookies = profile.get("cookies")
    if isinstance(cookies, dict):
        normalized["cookies"] = {
            str(name): str(value)
            for name, value in dict(cookies or {}).items()
            if str(name or "").strip()
        }
    elif isinstance(cookies, list):
        normalized["cookies"] = [
            dict(item)
            for item in list(cookies or [])
            if isinstance(item, dict) and str(item.get("name") or "").strip()
        ]
    elif profile.get("cookie"):
        normalized["cookies"] = _cookie_string_to_mapping(profile.get("cookie"))

    return {
        key: value
        for key, value in normalized.items()
        if value not in ({}, [], "", None)
    }


def load_scan_config(config_path):
    path = Path(str(config_path or "")).expanduser().resolve()

    if not path.exists():
        raise ValueError(f"Scan config not found: {path}")

    if path.suffix.lower() not in (".json",):
        raise ValueError("Scan config support currently accepts JSON files only.")

    try:
        with path.open("r", encoding="utf-8") as handle:
            raw_config = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid scan config JSON: {exc}") from exc

    if not isinstance(raw_config, dict):
        raise ValueError("Scan config must contain a JSON object.")

    scan_config = raw_config.get("scan", raw_config)

    if not isinstance(scan_config, dict):
        raise ValueError("Scan config 'scan' value must contain a JSON object.")

    return scan_config, path


def apply_scan_config(args, scan_config, config_path):
    cli_auth_material_supplied = bool(
        getattr(args, "auth_header", None)
        or getattr(args, "auth_cookie", None)
        or getattr(args, "user_a_cookie", None)
        or getattr(args, "user_b_cookie", None)
    )

    if not getattr(args, "url", None):
        args.url = scan_config.get("target") or scan_config.get("url")

    if not getattr(args, "mode", None) and scan_config.get("mode"):
        args.mode = str(scan_config.get("mode")).lower()
        if args.mode == "custom":
            args.custom_url_limit = True

    if not getattr(args, "custom_profile", None):
        custom_profile = (
            scan_config.get("custom_profile")
            or scan_config.get("behavior_profile")
        )
        if custom_profile:
            args.custom_profile = str(custom_profile).lower()

    if not getattr(args, "effective_mode", None):
        effective_mode = (
            getattr(args, "custom_profile", None)
            or scan_config.get("effective_mode")
            or scan_config.get("behavior_mode")
            or ("balanced" if getattr(args, "mode", None) == "custom" else None)
        )
        if effective_mode:
            args.effective_mode = str(effective_mode).lower()

    if getattr(args, "mode", None) == "custom" and not getattr(args, "custom_profile", None):
        args.custom_profile = str(getattr(args, "effective_mode", None) or "balanced").lower()

    if getattr(args, "max_urls", None) is None and scan_config.get("max_urls") is not None:
        args.max_urls = int(scan_config.get("max_urls"))
        args.custom_url_limit = True

    if not getattr(args, "features", None) and scan_config.get("features"):
        features = scan_config.get("features")
        args.features = ",".join(str(item) for item in features) if isinstance(features, list) else str(features)

    if not getattr(args, "enable_modules", False) and scan_config.get("enable_modules") is not None:
        args.enable_modules = _coerce_config_bool(scan_config.get("enable_modules"))

    if not getattr(args, "print_findings", False) and scan_config.get("print_findings") is not None:
        args.print_findings = _coerce_config_bool(scan_config.get("print_findings"))

    if not getattr(args, "verbose", False) and scan_config.get("verbose") is not None:
        args.verbose = _coerce_config_bool(scan_config.get("verbose"))

    if not getattr(args, "report", False) and scan_config.get("report") is not None:
        args.report = _coerce_config_bool(scan_config.get("report"))

    if not getattr(args, "report_formats", None) and scan_config.get("report_formats"):
        report_formats = scan_config.get("report_formats")
        args.report_formats = (
            ",".join(str(item) for item in report_formats)
            if isinstance(report_formats, list)
            else str(report_formats)
        )

    if getattr(args, "out_dir", "reports") == "reports" and scan_config.get("out_dir"):
        args.out_dir = str(scan_config.get("out_dir"))

    if not getattr(args, "engagement_preset", None):
        preset_value = scan_config.get("engagement_preset") or scan_config.get("preset")
        if preset_value:
            args.engagement_preset = str(preset_value)

    if not getattr(args, "delivery_bundle", False):
        bundle_value = (
            scan_config.get("delivery_bundle")
            if scan_config.get("delivery_bundle") is not None
            else scan_config.get("bundle")
        )
        if bundle_value is not None:
            args.delivery_bundle = _coerce_config_bool(bundle_value)

    if getattr(args, "bundle_dir", "delivery_bundles") == "delivery_bundles" and scan_config.get("bundle_dir"):
        args.bundle_dir = str(scan_config.get("bundle_dir"))

    if not getattr(args, "engagement_manifest", None) and scan_config.get("engagement_manifest"):
        args.engagement_manifest = str(scan_config.get("engagement_manifest"))

    if not getattr(args, "product_profile", None) and scan_config.get("product_profile"):
        args.product_profile = str(scan_config.get("product_profile"))

    if getattr(args, "profiles_file", "configs/product_profiles.json") == "configs/product_profiles.json" and scan_config.get("profiles_file"):
        args.profiles_file = str(scan_config.get("profiles_file"))

    if getattr(args, "registry_path", ".sentinelhunter/run_registry.json") == ".sentinelhunter/run_registry.json" and scan_config.get("registry_path"):
        args.registry_path = str(scan_config.get("registry_path"))

    if not getattr(args, "review_state", None) and scan_config.get("review_state"):
        args.review_state = str(scan_config.get("review_state"))

    if not getattr(args, "pricing_tier", None) and scan_config.get("pricing_tier"):
        args.pricing_tier = str(scan_config.get("pricing_tier"))

    if not getattr(args, "service_tags", None) and scan_config.get("service_tags"):
        service_tags = scan_config.get("service_tags")
        args.service_tags = (
            ",".join(str(item) for item in service_tags)
            if isinstance(service_tags, list)
            else str(service_tags)
        )

    bounty_section = scan_config.get("bounty") if isinstance(scan_config.get("bounty"), dict) else {}
    if not getattr(args, "bounty_mode", False):
        bounty_mode_value = (
            scan_config.get("bounty_mode")
            if scan_config.get("bounty_mode") is not None
            else bounty_section.get("enabled")
        )
        if bounty_mode_value is not None:
            args.bounty_mode = _coerce_config_bool(bounty_mode_value)

    if not getattr(args, "bounty_header", None):
        bounty_headers = (
            scan_config.get("bounty_header")
            or scan_config.get("bounty_researcher_header")
            or scan_config.get("researcher_header")
            or bounty_section.get("headers")
            or bounty_section.get("header")
            or bounty_section.get("researcher_header")
        )
        args.bounty_header = _config_auth_headers(bounty_headers)

    if not getattr(args, "bounty_scope", None):
        bounty_scope = (
            scan_config.get("bounty_scope")
            or scan_config.get("scope_rules")
            or scan_config.get("allowed_scope")
            or bounty_section.get("scope")
            or bounty_section.get("scope_rules")
            or bounty_section.get("allowed_scope")
        )
        args.bounty_scope = _normalize_bounty_scope_items(bounty_scope)

    if getattr(args, "bounty_max_rps", None) is None:
        bounty_rps = (
            scan_config.get("bounty_max_rps")
            if scan_config.get("bounty_max_rps") is not None
            else bounty_section.get("max_rps")
        )
        if bounty_rps is not None:
            args.bounty_max_rps = float(bounty_rps)

    if not getattr(args, "export_zip", False):
        export_zip_value = scan_config.get("export_zip")
        if export_zip_value is not None:
            args.export_zip = _coerce_config_bool(export_zip_value)

    if not getattr(args, "real_target_safe", False):
        safe_mode_value = (
            scan_config.get("real_target_safe")
            if scan_config.get("real_target_safe") is not None
            else scan_config.get("controlled_execution")
        )
        if safe_mode_value is not None:
            args.real_target_safe = _coerce_config_bool(safe_mode_value)

    if not getattr(args, "auth_label", None) and scan_config.get("auth_label"):
        args.auth_label = str(scan_config.get("auth_label"))

    if not getattr(args, "auth_header", None):
        auth_section = scan_config.get("auth") if isinstance(scan_config.get("auth"), dict) else {}
        auth_headers = (
            scan_config.get("auth_headers")
            or scan_config.get("auth_header")
            or auth_section.get("headers")
            or auth_section.get("header")
        )
        args.auth_header = _config_auth_headers(auth_headers)

    if not getattr(args, "auth_cookie", None):
        auth_section = scan_config.get("auth") if isinstance(scan_config.get("auth"), dict) else {}
        auth_cookies = (
            scan_config.get("auth_cookies")
            or scan_config.get("auth_cookie")
            or auth_section.get("cookies")
            or auth_section.get("cookie")
        )
        args.auth_cookie = _config_auth_cookies(auth_cookies)

    if not getattr(args, "crawl", False) and not getattr(args, "no_crawl", False):
        if scan_config.get("no_crawl") is not None:
            args.no_crawl = _coerce_config_bool(scan_config.get("no_crawl"))
        elif scan_config.get("crawl") is not None:
            args.no_crawl = not _coerce_config_bool(scan_config.get("crawl"))

    auth_context_profiles = {}

    if not cli_auth_material_supplied:
        auth_contexts = scan_config.get("auth_contexts") or scan_config.get("auth_context_profiles")
        auth_context_files = scan_config.get("auth_context_files")

        if isinstance(auth_context_files, dict):
            for context_name, context_file in auth_context_files.items():
                if str(context_name or "").strip() not in ("user_a", "user_b"):
                    continue

                auth_context_profiles[str(context_name)] = _normalize_auth_context_profile(
                    {"file": context_file},
                    config_path=config_path
                )

        if isinstance(auth_contexts, dict):
            for context_name, raw_profile in auth_contexts.items():
                if str(context_name or "").strip() not in ("user_a", "user_b"):
                    continue

                auth_context_profiles[str(context_name)] = _normalize_auth_context_profile(
                    raw_profile,
                    config_path=config_path
                )

    args.auth_context_profiles = {
        context_name: profile
        for context_name, profile in auth_context_profiles.items()
        if profile
    } or None

    return args


def validate_real_target_safe_target(target):
    parsed = urlparse(str(target or "").strip())

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, "Use a full http:// or https:// endpoint URL."

    path = parsed.path or ""
    if path in ("", "/"):
        return (
            False,
            "Root or bare-domain targets are blocked in real-target-safe mode because they can trigger broad probing."
        )

    if path.lower() in ("/home", "/index", "/index.html", "/default.aspx"):
        return (
            False,
            "Homepage-style targets are blocked in real-target-safe mode; provide a specific API or page endpoint."
        )

    return True, "accepted"


def apply_real_target_safe_overrides(args):
    args.mode = "quick"
    args.effective_mode = "quick"
    args.custom_profile = None
    args.no_crawl = True
    args.crawl = False
    args.max_urls = 1
    args.custom_url_limit = False
    return args


def _normalize_bounty_scope_items(raw_value):
    items = []
    for item in _config_list(raw_value):
        if isinstance(item, dict):
            value = item.get("value") or item.get("scope") or item.get("host") or item.get("root")
        else:
            value = item
        value_text = str(value or "").strip()
        if value_text:
            items.append(value_text)
    return items


def _bounty_scope_matches(parsed_target, raw_scope):
    scope = str(raw_scope or "").strip()
    if not scope:
        return False

    target_host = str(parsed_target.hostname or "").lower()
    target_path = parsed_target.path or "/"
    if not target_host:
        return False

    parsed_scope = urlparse(scope if "://" in scope else f"//{scope}")
    scope_host = str(parsed_scope.hostname or parsed_scope.netloc or scope).lower()
    scope_path = parsed_scope.path or ""

    if "/" in scope_host:
        scope_host, scope_path_from_host = scope_host.split("/", 1)
        scope_path = f"/{scope_path_from_host}"

    host_matches = False
    if scope_host.startswith("*."):
        base_host = scope_host[2:]
        host_matches = target_host == base_host or target_host.endswith(f".{base_host}")
    else:
        host_matches = target_host == scope_host

    if not host_matches:
        return False

    if scope_path and scope_path != "/":
        normalized_scope_path = scope_path.rstrip("/")
        return target_path == normalized_scope_path or target_path.startswith(f"{normalized_scope_path}/")

    return True


def validate_bounty_scope(target, scope_rules):
    rules = _normalize_bounty_scope_items(scope_rules)
    if not rules:
        return True, "accepted"

    parsed = urlparse(str(target or "").strip())
    for rule in rules:
        if _bounty_scope_matches(parsed, rule):
            return True, "accepted"

    return (
        False,
        "Target is outside the configured bounty scope. Provide an exact in-scope endpoint or update the allowed scope rules."
    )


def _coerce_bounty_rps(value):
    if value in (None, ""):
        return BOUNTY_SAFE_MAX_RPS
    try:
        parsed_value = float(value)
    except Exception:
        parsed_value = BOUNTY_SAFE_MAX_RPS
    if parsed_value <= 0:
        parsed_value = BOUNTY_SAFE_MAX_RPS
    return min(parsed_value, BOUNTY_SAFE_MAX_RPS)


def apply_bounty_mode_overrides(args):
    args.bounty_mode = True
    args.real_target_safe = True
    args.mode = "quick"
    args.effective_mode = "quick"
    args.custom_profile = None
    args.no_crawl = True
    args.crawl = False
    args.max_urls = 1
    args.custom_url_limit = False
    args.bounty_max_rps = _coerce_bounty_rps(getattr(args, "bounty_max_rps", None))

    if not getattr(args, "features", None):
        args.features = "core,auth,misconfig"
    if not getattr(args, "report", False):
        args.report = True
    if not getattr(args, "report_formats", None):
        args.report_formats = "json,html"
    if not getattr(args, "delivery_bundle", False):
        args.delivery_bundle = True
    if not getattr(args, "engagement_preset", None):
        args.engagement_preset = "bounty-safe"

    return args


def _bounty_report_context(args):
    if not getattr(args, "bounty_mode", False):
        return None

    return {
        "bounty_mode": True,
        "preset": getattr(args, "engagement_preset", None),
        "safe_mode": bool(getattr(args, "real_target_safe", False)),
        "crawl_enabled": not bool(getattr(args, "no_crawl", False)),
        "max_urls": getattr(args, "max_urls", None),
        "researcher_header_configured": bool(getattr(args, "bounty_header", None)),
        "scope_rules": list(getattr(args, "bounty_scope", None) or []),
        "request_rate_limit_rps": getattr(args, "bounty_max_rps", None),
        "targeting": "exact endpoint only",
        "validation_focus": "auth-diff, BOLA/IDOR, and high-signal endpoint validation",
    }


def _scan_execution_context(args, license_context=None):
    execution_context = {}
    if isinstance(license_context, dict):
        execution_context.update(license_context)

    bounty_context = _bounty_report_context(args)
    if isinstance(bounty_context, dict):
        execution_context.update(bounty_context)

    return execution_context or None


def _crawl_execution_context(workflow_context):
    crawl_stats = dict((workflow_context or {}).get("crawl_stats") or {})
    if not crawl_stats:
        return None

    context = {}
    for key in (
        "discovery_quality",
        "discovered_url_count",
        "selected_url_count",
        "requested_url_cap",
        "seed_only",
        "recovery_sources_attempted",
        "recovery_urls_added",
        "coverage_warning",
    ):
        if crawl_stats.get(key) is not None:
            context[key] = crawl_stats.get(key)

    if crawl_stats.get("discovery_degraded"):
        context.update({
            "discovery_degraded": True,
            "discovery_degraded_reasons": list(crawl_stats.get("degraded_reasons") or []),
            "discovery_failure_reason": crawl_stats.get("seed_fetch_failure_reason"),
            "discovery_seed_only_fallback": bool(crawl_stats.get("seed_only_fallback")),
            "discovery_seed_rate_limited": bool(crawl_stats.get("seed_rate_limited")),
        })

    return context or None


def _auth_preflight_execution_context(workflow_context):
    preflight_result = (workflow_context or {}).get("auth_preflight_result")
    if not isinstance(preflight_result, dict) or not preflight_result:
        return None

    try:
        from core.auth_context_preflight import auth_preflight_fields
    except Exception:
        return None

    return auth_preflight_fields(preflight_result)


def build_scan_context_label(auth_headers=None, auth_cookies=None, auth_label=None):
    authenticated = bool(auth_headers or auth_cookies)

    if not authenticated:
        return "Unauthenticated"

    label = str(auth_label or "").strip()
    if label:
        return f"Authenticated ({label})"

    return "Authenticated"


def apply_auth_context(request_engine, target, auth_headers=None, auth_cookies=None):
    if request_engine is None:
        return

    try:
        if auth_headers:
            request_engine.update_headers(dict(auth_headers))
    except Exception:
        pass

    if not auth_cookies:
        return

    try:
        parsed = urlparse(str(target or ""))
        cookie_domain = parsed.hostname or parsed.netloc or None
    except Exception:
        cookie_domain = None

    for cookie_name, cookie_value in dict(auth_cookies or {}).items():
        try:
            if cookie_domain:
                request_engine.session.cookies.set(
                    cookie_name,
                    cookie_value,
                    domain=cookie_domain
                )
            else:
                request_engine.session.cookies.set(cookie_name, cookie_value)
        except Exception:
            continue


def _current_terminal_width():
    try:
        width = int(getattr(RESULTS_CONSOLE.size, "width", 0) or 0)
    except Exception:
        width = 0

    return max(width, 72) if width else 120


def _output_layout_mode():
    width = _current_terminal_width()

    if width < NARROW_TERMINAL_WIDTH:
        return "compact"

    if width < WIDE_TERMINAL_WIDTH:
        return "standard"

    return "wide"


def _join_output_items(items):
    normalized_items = [
        str(item)
        for item in list(items or [])
        if str(item or "").strip()
    ]

    if not normalized_items:
        return "-"

    if _output_layout_mode() == "compact":
        return "\n".join(normalized_items)

    return ", ".join(normalized_items)


def _summary_url_max_length():
    layout_mode = _output_layout_mode()

    if layout_mode == "wide":
        return 72

    if layout_mode == "standard":
        return 52

    return 40


def _lead_url_max_length():
    layout_mode = _output_layout_mode()

    if layout_mode == "wide":
        return 56

    if layout_mode == "standard":
        return 44

    return 34


def _bullet_lines(items, limit=None):
    selected_items = list(items or [])

    if limit is not None:
        selected_items = selected_items[:limit]

    return [
        f"- {item}"
        for item in selected_items
        if str(item or "").strip()
    ]


def format_group_list(groups):
    if not groups:
        return "default"

    ordered = [
        group for group in
        ("core", "auth", "misconfig", "api", "client", "advanced", "modules")
        if group in groups
    ]

    return ",".join(ordered)


def run_scan(
    target,
    profile=None,
    mode="quick",
    no_crawl=False,
    feature_groups=None,
    max_urls_override=None,
    auth_headers=None,
    auth_cookies=None,
    extra_headers=None,
    scan_context_label="Unauthenticated",
    auth_context_profiles=None,
    controlled_execution=False,
    bounty_mode=False,
    bounty_context=None,
    custom_url_limit=False,
    effective_mode=None,
    request_rate_limit=None,
    custom_profile=None
):
    if auth_context_profiles is None:
        try:
            auth_context_profiles = __import__("json").loads(
                __import__("os").environ.get("SH_AUTH_CONTEXTS", "{}") or "{}"
            )
        except Exception:
            auth_context_profiles = None

    controller = ScanController(
        target=target,
        profile=profile,
        mode=mode,
        no_crawl=no_crawl,
        feature_groups=feature_groups,
        max_urls_override=max_urls_override,
        auth_headers=auth_headers,
        auth_cookies=auth_cookies,
        extra_headers=extra_headers,
        scan_context_label=scan_context_label,
        auth_context_profiles=auth_context_profiles,
        controlled_execution=controlled_execution,
        bounty_mode=bounty_mode,
        bounty_context=bounty_context,
        custom_url_limit=custom_url_limit,
        effective_mode=effective_mode,
        request_rate_limit=request_rate_limit
    )
    scan_id, results = controller.run()
    workflow_context = {
        "discovered_urls": list(getattr(controller, "discovered_urls", []) or []),
        "selected_urls": list(getattr(controller, "selected_urls", []) or []),
        "crawl_stats": dict(getattr(controller, "crawl_stats", {}) or {}),
        "scan_context_label": scan_context_label,
        "authenticated": bool(auth_headers or auth_cookies or auth_context_profiles),
        "auth_diff_contexts": list(getattr(controller, "auth_diff_contexts", []) or []),
        "auth_diff_message": str(getattr(controller, "auth_diff_message", "") or ""),
        "auth_diff_compared_endpoints": int(
            getattr(controller, "auth_diff_compared_endpoints", 0) or 0
        ),
        "auth_preflight_result": dict(getattr(controller, "auth_preflight_result", {}) or {}),
        "controlled_execution": bool(getattr(controller, "controlled_execution", False)),
        "bounty_mode": bool(getattr(controller, "bounty_mode", False)),
        "bounty_context": dict(getattr(controller, "bounty_context", {}) or {}),
        "custom_profile": getattr(controller, "custom_profile", None)
    }
    return scan_id, results, workflow_context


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


def _promote_strong_auth_findings(findings):
    promoted = 0

    for finding in list(findings or []):
        is_dict = isinstance(finding, dict)

        def read_field(name, default=None):
            return finding.get(name, default) if is_dict else getattr(finding, name, default)

        def write_field(name, value):
            if is_dict:
                finding[name] = value
            else:
                try:
                    setattr(finding, name, value)
                except Exception:
                    pass

        vuln_type = str(read_field("vuln_type") or read_field("type") or "").lower()
        if vuln_type != "auth_diff":
            continue

        url = str(read_field("url") or "")
        if not url:
            continue

        evidence = read_field("evidence") or {}
        if not isinstance(evidence, dict):
            evidence = {}

        keep, validation_status, validation_reason = _auth_validation_decision(finding)
        if (
            not keep
            or validation_status != "validated"
            or validation_reason != "cross_user_protected_content_delta"
        ):
            continue

        status = evidence.get("status", 200)
        status_user_a = evidence.get("status_user_a") or evidence.get("user_a_status")
        status_user_b = evidence.get("status_user_b") or evidence.get("user_b_status")
        similarity = evidence.get("similarity")
        length_diff = evidence.get("length_difference") or evidence.get("len_diff") or 0

        try:
            status_user_a = int(status_user_a)
            status_user_b = int(status_user_b)
        except Exception:
            continue

        try:
            similarity = float(similarity)
        except Exception:
            continue

        try:
            length_diff = float(length_diff)
        except Exception:
            length_diff = 0

        if not (200 <= status_user_a < 300 and 200 <= status_user_b < 300):
            continue

        if similarity > 0.95:
            continue

        if int(status) != 200:
            continue

        if length_diff < 1000:
            continue

        write_field("vuln_type", "confirmed_bola_candidate")
        write_field("type", "confirmed_bola_candidate")
        write_field("title", "Broken Object Level Authorization (BOLA)")
        write_field("severity", "Critical")

        promoted += 1

    return findings, promoted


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


def _format_summary_url(url, max_length=60):
    value = str(url or "")

    if not value or len(value) <= max_length:
        return value

    try:
        parsed = urlparse(value)
    except Exception:
        return value[: max_length - 3] + "..."

    if not parsed.scheme or not parsed.netloc:
        return value[: max_length - 3] + "..."

    prefix = parsed.netloc
    remainder = parsed.path or "/"

    if parsed.query:
        remainder = f"{remainder}?{parsed.query}"

    if len(prefix) + 4 >= max_length:
        return prefix

    available = max_length - len(prefix) - 3
    shortened = remainder[:available].rstrip("/")

    if not shortened:
        return prefix

    if not shortened.startswith("/"):
        shortened = f"/{shortened}"

    return f"{prefix}{shortened}..."


def _format_lead_url(url, max_length=52):
    value = str(url or "")

    if not value:
        return "-"

    try:
        normalized_url, _ = urldefrag(value)
        parsed = urlparse(normalized_url)
    except Exception:
        return value[:max_length]

    host = parsed.netloc or value
    path = parsed.path or ""

    if parsed.query:
        path = f"{path}?{parsed.query}"

    compact = f"{host}{path}"
    if len(compact) <= max_length:
        return compact

    if len(host) >= max_length - 4:
        return f"{host[:max_length - 3]}..."

    remaining = max_length - len(host) - 3
    shortened_path = path[:remaining].rstrip("/")

    if not shortened_path:
        return host

    if not shortened_path.startswith("/"):
        shortened_path = f"/{shortened_path}"

    return f"{host}{shortened_path}..."


def _classify_endpoint(url):
    value = str(url or "")

    try:
        parsed = urlparse(value)
        path_l = (parsed.path or "/").lower()
    except Exception:
        path_l = value.lower()

    static_exts = (
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
        ".map", ".webp", ".mp4", ".mp3", ".pdf"
    )

    if path_l.endswith(static_exts):
        return "Static/resources", "LOW"

    if (
        path_l == "/api"
        or path_l.startswith("/api/")
        or "/api/" in path_l
        or path_l.endswith(".json")
        or path_l.startswith("/v1/")
        or path_l.startswith("/v2/")
        or path_l.startswith("/v3/")
        or "/graphql" in path_l
        or "/swagger" in path_l
        or "/openapi" in path_l
        or "/api-docs" in path_l
    ):
        return "API endpoints", "HIGH"

    if any(token in path_l for token in ("/login", "/register", "/signup", "/signin", "/auth", "/password", "/reset", "/session", "/oauth", "/token")):
        return "Auth-related", "HIGH"

    if any(token in path_l for token in ("/admin", "/internal", "/debug", "/console", "/manage", "/staff")):
        return "Admin/internal", "HIGH"

    if any(token in path_l for token in ("/dashboard", "/account", "/profile", "/panel", "/settings", "/me", "/user", "/users", "/orders", "/basket", "/cart")):
        return "Dashboard/user panels", "MEDIUM"

    return "General pages", "LOW"


def _manual_test_suggestions(category, priority):
    if category == "API endpoints":
        return [
            "Try IDOR by changing numeric or object IDs",
            "Try unauthorized access without token",
            "Replay requests with modified parameters",
            "Check for excessive data leakage"
        ]

    if category == "Auth-related":
        return [
            "Try auth bypass with missing or altered tokens",
            "Check login or reset flows for enumeration",
            "Replay authenticated requests after logout",
            "Probe CSRF and weak redirect handling"
        ]

    if category == "Admin/internal":
        return [
            "Try direct access without admin role",
            "Check role-based access bypass",
            "Probe debug parameters and verbose errors",
            "Look for config or stack trace leakage"
        ]

    if category == "Dashboard/user panels":
        return [
            "Change identifiers to test horizontal access",
            "Compare guest vs user responses",
            "Check profile or settings updates for weak authorization"
        ]

    if priority == "LOW":
        return [
            "Review for hidden routes, source maps, and comments"
        ]

    return [
        "Inspect the flow manually and compare authenticated vs unauthenticated behavior"
    ]


def _finding_guidance(finding):
    vuln_type = finding["vuln_type"]
    parameter = (finding["parameter"] or "").lower()

    if vuln_type == "missing_security_header":
        if parameter == "x-frame-options":
            return (
                "Missing clickjacking protection can make sensitive pages frameable.",
                "Test clickjacking on state-changing pages and sensitive views."
            )
        if parameter == "x-content-type-options":
            return (
                "Missing nosniff protection can increase content-sniffing risk.",
                "Test for content sniffing on user-controlled uploads or reflected content."
            )
        if parameter == "referrer-policy":
            return (
                "Referrer data may leak internal paths or sensitive identifiers.",
                "Check whether tokens, IDs, or internal paths leak through outbound navigation."
            )
        if parameter == "permissions-policy":
            return (
                "Browser features may be left broadly available where they are not needed.",
                "Review whether sensitive browser capabilities are exposed on untrusted pages."
            )

        return (
            "Missing headers can widen attack surface when combined with other weaknesses.",
            "Test the relevant browser behavior directly on sensitive pages."
        )

    if vuln_type == "api_docs_ui_exposed":
        return (
            "Exposed API documentation can reveal hidden endpoints, parameters, and schemas.",
            "Review documented routes for unauthenticated access, IDOR, and excessive data exposure."
        )

    if vuln_type == "auth_bypass":
        return (
            "Unauthenticated and authenticated responses look materially equivalent.",
            "Replay the same request without credentials and compare body, headers, and accessible actions."
        )

    if vuln_type == "idor_possible":
        return (
            "Different authenticated contexts saw materially different object responses on the same endpoint.",
            "Change object identifiers and compare User A vs User B responses for horizontal access issues."
        )

    if vuln_type == "privilege_escalation":
        return (
            "A lower-privilege context appears to receive the same privileged response as a higher-privilege context.",
            "Replay the same request with a low-privilege account and verify whether privileged actions remain allowed."
        )

    if vuln_type in {"graphql_interface_exposed", "graphql_endpoint_exposed"}:
        return (
            "Exposed GraphQL surfaces can reveal schema details and sensitive operations.",
            "Try introspection, weak authorization checks, and over-broad object access."
        )

    if vuln_type == "openapi_schema_exposed":
        return (
            "An exposed schema can reveal unadvertised routes and parameters.",
            "Replay documented requests and test auth gaps, IDOR, and data exposure."
        )

    return (
        "This result may point to a useful attack surface worth manual validation.",
        "Reproduce it manually and probe nearby endpoints or parameters."
    )


def _build_endpoint_leads(discovered_urls):
    leads = []
    seen = set()
    priority_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

    for url in list(discovered_urls or []):
        normalized_url, _ = urldefrag(str(url or ""))

        if not normalized_url or normalized_url in seen:
            continue

        seen.add(normalized_url)
        category, priority = _classify_endpoint(normalized_url)
        leads.append({
            "url": normalized_url,
            "display_url": _format_lead_url(normalized_url),
            "category": category,
            "priority": priority,
            "suggestions": _manual_test_suggestions(category, priority)
        })

    return sorted(
        leads,
        key=lambda item: (
            priority_rank.get(item["priority"], 9),
            item["category"],
            item["display_url"]
        )
    )


def _looks_like_identifier(segment):
    value = str(segment or "").strip().lower()
    if not value:
        return False

    return bool(
        ID_SEGMENT_RE.match(value)
        or UUID_SEGMENT_RE.match(value)
        or HEX_TOKEN_RE.match(value)
    )


def _normalize_lead_signature(url):
    try:
        parsed = urlparse(str(url or ""))
        path = parsed.path or "/"
    except Exception:
        return "/"

    segments = [segment for segment in path.split("/") if segment]
    normalized_segments = []

    for segment in segments:
        lowered = segment.lower()
        if _looks_like_identifier(lowered):
            normalized_segments.append("{id}")
        else:
            normalized_segments.append(lowered)

    if not normalized_segments:
        return "/"

    return "/" + "/".join(normalized_segments)


def _correlate_lead_evidence(path_l, finding_types):
    evidence = []

    if "api_docs_ui_exposed" in finding_types and any(token in path_l for token in ("/api", "/api-docs", "/swagger", "/openapi")):
        evidence.append("Existing API docs exposure makes adjacent object endpoints worth reviewing first.")

    if "openapi_schema_exposed" in finding_types and any(token in path_l for token in ("/api", "/swagger", "/openapi")):
        evidence.append("An exposed schema can help map hidden object routes and parameters.")

    if any(finding in finding_types for finding in ("graphql_interface_exposed", "graphql_endpoint_exposed")) and "/graphql" in path_l:
        evidence.append("The scan already observed a GraphQL surface here, so authorization checks are worth manual review.")

    return " ".join(evidence)


def _analyze_level2_endpoint(url, finding_types):
    try:
        parsed = urlparse(str(url or ""))
        path_l = (parsed.path or "/").lower()
    except Exception:
        parsed = None
        path_l = str(url or "").lower()

    signature = _normalize_lead_signature(url)
    display_label = signature if signature != "/" else (parsed.netloc if parsed else str(url or "/"))

    static_exts = (
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
        ".map", ".webp", ".mp4", ".mp3", ".pdf"
    )
    object_tokens = ("user", "users", "account", "accounts", "order", "orders", "invoice", "invoices", "transaction", "transactions", "customer", "customers")
    auth_tokens = ("login", "register", "signup", "signin", "auth", "session", "password", "reset", "oauth", "token")
    admin_tokens = ("admin", "internal", "debug", "console", "manage", "staff")
    panel_tokens = ("profile", "dashboard", "panel", "settings", "me")
    api_docs_tokens = ("/api-docs", "/swagger", "/openapi", "/graphql")

    has_object_token = any(f"/{token}" in path_l or path_l.endswith(token) for token in object_tokens)
    has_auth_token = any(f"/{token}" in path_l or path_l.endswith(token) for token in auth_tokens)
    has_admin_token = any(f"/{token}" in path_l or path_l.endswith(token) for token in admin_tokens)
    has_panel_token = any(f"/{token}" in path_l or path_l.endswith(token) for token in panel_tokens)
    has_api_token = (
        path_l == "/api"
        or path_l.startswith("/api/")
        or "/api/" in path_l
        or path_l.startswith("/v1/")
        or path_l.startswith("/v2/")
        or path_l.startswith("/v3/")
        or any(token in path_l for token in api_docs_tokens)
    )
    has_id_slot = "{id}" in signature

    if path_l.endswith(static_exts):
        return {
            "priority": "LOW",
            "label": display_label,
            "why": "Static resources can still reveal source maps, embedded routes, or client-side secrets.",
            "tests": ["Review source maps, embedded endpoints, and comments for hidden attack surface."],
            "success": "You recover hidden routes, credentials, or internal implementation details.",
            "evidence": "",
            "rank": 4
        }

    if "/graphql" in path_l:
        return {
            "priority": "CRITICAL",
            "label": display_label,
            "why": "GraphQL endpoints often expose rich object graphs and are high-value targets for weak object-level authorization.",
            "tests": [
                "Try introspection and schema enumeration",
                "Query another user's objects with a lower-privilege account",
                "Replay GraphQL requests without auth headers"
            ],
            "success": "You can enumerate schema details or access objects outside your account scope.",
            "evidence": _correlate_lead_evidence(path_l, finding_types),
            "rank": 0
        }

    if has_admin_token:
        return {
            "priority": "CRITICAL",
            "label": display_label,
            "why": "Admin or internal endpoints are direct access-control targets and often expose privileged operations.",
            "tests": [
                "Try direct access without authentication",
                "Replay with a low-privilege account",
                "Check role enforcement on every action"
            ],
            "success": "Admin-only content or actions become accessible without the required role.",
            "evidence": _correlate_lead_evidence(path_l, finding_types),
            "rank": 1
        }

    if has_api_token or has_object_token or has_id_slot:
        return {
            "priority": "CRITICAL",
            "label": display_label,
            "why": "Object-style or API endpoints are common sources of IDOR, weak authorization, and sensitive-data exposure.",
            "tests": [
                "Replace numeric or object IDs and compare responses",
                "Try horizontal access with another account",
                "Remove auth and replay the same request"
            ],
            "success": "You can access another user's record, action, or data with changed IDs or weaker auth.",
            "evidence": _correlate_lead_evidence(path_l, finding_types),
            "rank": 2
        }

    if has_auth_token or has_panel_token:
        return {
            "priority": "HIGH",
            "label": display_label,
            "why": "Auth, session, profile, and dashboard routes often expose weak access-control patterns around identity state.",
            "tests": [
                "Try direct access before login",
                "Replay requests after logout or with a lower-privilege account",
                "Check whether profile or session data leaks without proper authorization"
            ],
            "success": "Protected content remains accessible or user state can be viewed or changed without the right session.",
            "evidence": _correlate_lead_evidence(path_l, finding_types),
            "rank": 3
        }

    if any(token in path_l for token in ("/docs", "/help", "/about")):
        return {
            "priority": "LOW",
            "label": display_label,
            "why": "Informational pages are lower-value but can still reveal routes, references, and hidden functionality.",
            "tests": ["Inspect linked routes, comments, and references to hidden application areas."],
            "success": "You uncover additional routes or internal references worth deeper manual testing.",
            "evidence": "",
            "rank": 5
        }

    return {
        "priority": "MEDIUM",
        "label": display_label,
        "why": "Generic application pages can still reveal weak authorization or sensitive content transitions.",
        "tests": [
            "Compare guest and authenticated responses",
            "Check whether linked actions or content differ by privilege level"
        ],
        "success": "The page exposes content, transitions, or linked actions that should require stronger authorization.",
        "evidence": _correlate_lead_evidence(path_l, finding_types),
        "rank": 6
    }


def _build_level2_leads(discovered_urls, findings_list):
    finding_types = {
        _normalize_finding_for_terminal(finding)["vuln_type"]
        for finding in list(findings_list or [])
    }
    grouped = {}
    priority_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    for raw_url in list(discovered_urls or []):
        normalized_url, _ = urldefrag(str(raw_url or ""))
        if not normalized_url:
            continue

        lead = _analyze_level2_endpoint(normalized_url, finding_types)
        signature = _normalize_lead_signature(normalized_url)
        key = (lead["priority"], lead["label"], signature)

        if key not in grouped:
            grouped[key] = {
                "priority": lead["priority"],
                "label": lead["label"],
                "why": lead["why"],
                "tests": list(lead["tests"]),
                "success": lead["success"],
                "evidence": lead["evidence"],
                "rank": lead["rank"],
                "examples": [],
                "signature": signature
            }

        if normalized_url not in grouped[key]["examples"]:
            grouped[key]["examples"].append(normalized_url)

        for test in lead["tests"]:
            if test not in grouped[key]["tests"]:
                grouped[key]["tests"].append(test)

        if not grouped[key]["evidence"] and lead["evidence"]:
            grouped[key]["evidence"] = lead["evidence"]

    ordered = sorted(
        grouped.values(),
        key=lambda item: (
            priority_rank.get(item["priority"], 9),
            item["rank"],
            item["label"]
        )
    )

    selected = [lead for lead in ordered if lead["priority"] in {"CRITICAL", "HIGH"}]

    if len(selected) < 8:
        for lead in ordered:
            if lead in selected:
                continue
            selected.append(lead)
            if len(selected) >= 8:
                break

    return selected[:8]


def _detect_lead_generation_limit(workflow_context=None):
    workflow_context = workflow_context or {}
    discovered_urls = workflow_context.get("discovered_urls", []) or workflow_context.get("selected_urls", []) or []
    crawl_stats = dict(workflow_context.get("crawl_stats", {}) or {})

    discovered_count = len(discovered_urls)

    if discovered_count <= 1:
        return True, f"only {discovered_count} URL discovered" if discovered_count == 1 else "no URLs discovered"

    html_pages = int(crawl_stats.get("html_pages", 0) or 0)
    link_candidates = int(crawl_stats.get("link_candidates", 0) or 0)
    js_url_candidates = int(crawl_stats.get("js_url_candidates", 0) or 0)
    js_endpoint_candidates = int(crawl_stats.get("js_endpoint_candidates", 0) or 0)
    script_file_candidates = int(crawl_stats.get("script_file_candidates", 0) or 0)
    fetch_failures = int(crawl_stats.get("fetch_failures", 0) or 0)

    degraded_discovery = (
        fetch_failures > 0 or (
            html_pages <= 1
            and link_candidates == 0
            and js_url_candidates == 0
            and js_endpoint_candidates == 0
            and script_file_candidates == 0
        )
    )

    if degraded_discovery:
        return True, "degraded crawl (e.g., HTTP 503 or no usable HTML/JS discovery)"

    return False, ""


def _render_limited_leads_message(reason):
    RESULTS_CONSOLE.print()
    RESULTS_CONSOLE.print("=== Bug Bounty Leads ===")
    RESULTS_CONSOLE.print(
        Panel(
            "\n".join([
                "Lead generation limited due to insufficient discovery.",
                f"Reason: {reason}.",
                "Recommendation: retry scan or use alternative target path."
            ]),
            title="Lead Generation Limited",
            border_style="yellow"
        )
    )


def _build_level3_context_label(workflow_context=None):
    workflow_context = workflow_context or {}
    scan_context_label = str(
        workflow_context.get("scan_context_label") or "Unauthenticated"
    )

    if str(scan_context_label).lower().startswith("authenticated"):
        return (
            f"{scan_context_label}; compare this endpoint against "
            "Unauthenticated and a second authenticated user."
        )

    return (
        f"{scan_context_label}; compare this endpoint against "
        "authenticated User A and User B sessions."
    )


def _analyze_level3_endpoint(url, finding_types, workflow_context=None):
    try:
        parsed = urlparse(str(url or ""))
        path_l = (parsed.path or "/").lower()
    except Exception:
        parsed = None
        path_l = str(url or "").lower()

    static_exts = (
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
        ".map", ".webp", ".mp4", ".mp3", ".pdf"
    )

    if path_l.endswith(static_exts):
        return None

    signature = _normalize_lead_signature(url)
    display_label = signature if signature != "/" else (
        parsed.netloc if parsed else str(url or "/")
    )
    context_label = _build_level3_context_label(workflow_context)
    correlation = _correlate_lead_evidence(path_l, finding_types)

    object_tokens = (
        "user", "users", "account", "accounts", "order", "orders",
        "invoice", "invoices", "transaction", "transactions",
        "customer", "customers", "profile", "profiles"
    )
    auth_tokens = (
        "auth", "login", "register", "signup", "signin",
        "session", "token", "password", "reset"
    )
    admin_tokens = ("admin", "internal", "debug", "console", "manage", "staff")
    dashboard_tokens = ("dashboard", "panel", "settings", "profile", "me")

    has_id_slot = "{id}" in signature
    has_api_token = (
        path_l == "/api"
        or path_l.startswith("/api/")
        or "/api/" in path_l
        or path_l.startswith("/v1/")
        or path_l.startswith("/v2/")
        or path_l.startswith("/v3/")
    )
    has_graphql_token = "/graphql" in path_l
    has_object_token = any(
        f"/{token}" in path_l or path_l.endswith(token)
        for token in object_tokens
    )
    has_admin_token = any(
        f"/{token}" in path_l or path_l.endswith(token)
        for token in admin_tokens
    )
    has_auth_token = any(
        f"/{token}" in path_l or path_l.endswith(token)
        for token in auth_tokens
    )
    has_dashboard_token = any(
        f"/{token}" in path_l or path_l.endswith(token)
        for token in dashboard_tokens
    )

    if has_graphql_token:
        return {
            "priority": "CRITICAL",
            "label": display_label,
            "context": context_label,
            "why": "GraphQL endpoints often expose high-value object access patterns and weak authorization boundaries.",
            "tests": [
                "Access the same query with User A and User B",
                "Try introspection and request objects outside your account scope",
                "Remove auth and replay the same GraphQL operation"
            ],
            "success": "Objects or operations outside the current account become accessible.",
            "evidence": correlation,
            "rank": 0
        }

    if has_admin_token:
        return {
            "priority": "CRITICAL",
            "label": display_label,
            "context": context_label,
            "why": "Admin and internal routes are strong vertical-privilege targets.",
            "tests": [
                "Try accessing without authentication",
                "Try accessing with a low-privilege account",
                "Compare responses across different user roles"
            ],
            "success": "Admin content or actions are available without the required role.",
            "evidence": correlation,
            "rank": 1
        }

    if has_api_token or has_object_token or has_id_slot:
        return {
            "priority": "CRITICAL",
            "label": display_label,
            "context": context_label,
            "why": "Object-style API routes are common sources of IDOR, horizontal access control failures, and data exposure.",
            "tests": [
                "Modify numeric or object IDs and compare responses",
                "Replay the same request with User A and User B",
                "Remove auth and replay the same request"
            ],
            "success": "Another user's record, object, or workflow becomes accessible.",
            "evidence": correlation,
            "rank": 2
        }

    if has_auth_token or has_dashboard_token:
        return {
            "priority": "HIGH",
            "label": display_label,
            "context": context_label,
            "why": "Auth, session, profile, and dashboard routes often reveal authorization gaps across privilege levels.",
            "tests": [
                "Try accessing without login",
                "Replay the same request with a lower-privilege account",
                "Compare response differences between User A and User B"
            ],
            "success": "Protected content or actions remain available without the expected session or role.",
            "evidence": correlation,
            "rank": 3
        }

    return None


def _build_level3_auth_leads(discovered_urls, findings_list, workflow_context=None):
    finding_types = {
        _normalize_finding_for_terminal(finding)["vuln_type"]
        for finding in list(findings_list or [])
    }
    grouped = {}
    priority_rank = {"CRITICAL": 0, "HIGH": 1}

    for raw_url in list(discovered_urls or []):
        normalized_url, _ = urldefrag(str(raw_url or ""))
        if not normalized_url:
            continue

        lead = _analyze_level3_endpoint(
            normalized_url,
            finding_types,
            workflow_context=workflow_context
        )
        if not lead:
            continue

        signature = _normalize_lead_signature(normalized_url)
        key = (lead["priority"], lead["label"], signature)

        if key not in grouped:
            grouped[key] = {
                "priority": lead["priority"],
                "label": lead["label"],
                "context": lead["context"],
                "why": lead["why"],
                "tests": list(lead["tests"]),
                "success": lead["success"],
                "evidence": lead["evidence"],
                "rank": lead["rank"],
                "examples": [],
                "signature": signature
            }

        if normalized_url not in grouped[key]["examples"]:
            grouped[key]["examples"].append(normalized_url)

        for test in lead["tests"]:
            if test not in grouped[key]["tests"]:
                grouped[key]["tests"].append(test)

        if not grouped[key]["evidence"] and lead["evidence"]:
            grouped[key]["evidence"] = lead["evidence"]

    ordered = sorted(
        grouped.values(),
        key=lambda item: (
            priority_rank.get(item["priority"], 9),
            item["rank"],
            item["label"]
        )
    )

    return ordered[:6]


def _render_level3_auth_testing_guidance(findings_list, workflow_context=None):
    workflow_context = workflow_context or {}
    discovered_urls = workflow_context.get("discovered_urls", []) or workflow_context.get("selected_urls", []) or []
    scan_context_label = workflow_context.get("scan_context_label", "Unauthenticated")
    level3_leads = _build_level3_auth_leads(
        discovered_urls,
        findings_list,
        workflow_context=workflow_context
    )

    RESULTS_CONSOLE.print()
    RESULTS_CONSOLE.print("=== Level 3 Auth Testing Guidance ===")

    summary_table = Table(show_header=False, box=None, pad_edge=False)
    summary_table.add_column(style="bold green")
    summary_table.add_column()
    summary_table.add_row("Scan Context", str(scan_context_label))
    summary_table.add_row("Rendered auth leads", str(len(level3_leads)))
    summary_table.add_row(
        "Critical auth leads",
        str(sum(1 for lead in level3_leads if lead["priority"] == "CRITICAL"))
    )
    summary_table.add_row(
        "High auth leads",
        str(sum(1 for lead in level3_leads if lead["priority"] == "HIGH"))
    )

    RESULTS_CONSOLE.print(
        Panel(
            summary_table,
            title="Level 3 Summary",
            border_style="green"
        )
    )

    if not level3_leads:
        RESULTS_CONSOLE.print(
            Panel(
                "No focused authenticated-testing leads were extracted from the current discovery set.",
                border_style="green"
            )
        )
        return

    for lead in level3_leads:
        lines = [
            f"[{lead['priority']}] {lead['label']}",
            f"Context: {lead['context']}",
            f"Why: {lead['why']}",
            f"Test: {'; '.join(lead['tests'][:3])}",
            f"Success signal: {lead['success']}"
        ]

        if lead["evidence"]:
            lines.append(f"Scan evidence: {lead['evidence']}")

        if lead["examples"]:
            example_urls = ", ".join(
                _format_lead_url(url, max_length=44)
                for url in lead["examples"][:2]
            )
            lines.append(f"Examples: {example_urls}")

        RESULTS_CONSOLE.print(
            Panel(
                "\n".join(lines),
                border_style="green"
            )
        )


def _render_level3_auth_findings(findings_list, workflow_context=None):
    workflow_context = workflow_context or {}
    layout_mode = _output_layout_mode()
    available_contexts = list(workflow_context.get("auth_diff_contexts", []) or [])
    compared_endpoints = int(
        workflow_context.get("auth_diff_compared_endpoints", 0) or 0
    )
    auth_message = str(
        workflow_context.get("auth_diff_message", "") or ""
    )
    normalized_findings = [
        _normalize_finding_for_terminal(finding)
        for finding in list(findings_list or [])
    ]
    auth_findings = [
        finding for finding in normalized_findings
        if finding["vuln_type"] in AUTH_DIFF_FINDING_TYPES
    ]

    RESULTS_CONSOLE.print()
    RESULTS_CONSOLE.print("=== Level 3 Auth Findings ===")

    if len(available_contexts) < 2:
        RESULTS_CONSOLE.print(
            Panel(
                "Auth differential analysis requires multiple contexts.",
                border_style="green"
            )
        )
        return

    summary_table = Table(show_header=False, box=None, pad_edge=False)
    summary_table.add_column(style="bold green")
    summary_table.add_column()
    summary_table.add_row("Contexts", _join_output_items(available_contexts))
    summary_table.add_row("Compared endpoints", str(compared_endpoints))
    summary_table.add_row("Auth diff findings", str(len(auth_findings)))

    RESULTS_CONSOLE.print(
        Panel(
            summary_table,
            title="Auth Diff Summary",
            border_style="green"
        )
    )

    if not auth_findings:
        RESULTS_CONSOLE.print(
            Panel(
                auth_message or "No auth differential findings detected across available contexts.",
                border_style="green"
            )
        )
        return

    for finding in auth_findings:
        context_line = finding["parameter"] or "-"
        lines = [
            f"[{finding['severity'].upper() or 'INFO'}] {finding['vuln_type'].replace('_', ' ')}",
            f"Endpoint: {finding['url'] or '-'}",
            f"Contexts: {context_line}"
        ]

        if finding["evidence"]:
            if layout_mode == "compact":
                lines.append("Difference:")
                lines.extend(str(finding["evidence"]).splitlines())
            else:
                lines.append(f"Difference:\n{finding['evidence']}")

        RESULTS_CONSOLE.print(
            Panel(
                "\n".join(lines),
                border_style="green"
            )
        )


def _render_level2_bug_hunting_leads(findings_list, workflow_context=None):
    workflow_context = workflow_context or {}
    layout_mode = _output_layout_mode()
    discovered_urls = workflow_context.get("discovered_urls", []) or workflow_context.get("selected_urls", []) or []
    level2_leads = _build_level2_leads(discovered_urls, findings_list)

    RESULTS_CONSOLE.print()
    RESULTS_CONSOLE.print("=== Level 2 Bug Hunting Leads ===")

    summary_table = Table(show_header=False, box=None, pad_edge=False)
    summary_table.add_column(style="bold magenta")
    summary_table.add_column()
    summary_table.add_row("Rendered leads", str(len(level2_leads)))
    summary_table.add_row(
        "Critical leads",
        str(sum(1 for lead in level2_leads if lead["priority"] == "CRITICAL"))
    )
    summary_table.add_row(
        "High leads",
        str(sum(1 for lead in level2_leads if lead["priority"] == "HIGH"))
    )

    RESULTS_CONSOLE.print(
        Panel(
            summary_table,
            title="Level 2 Summary",
            border_style="magenta"
        )
    )

    for lead in level2_leads:
        lines = [f"[{lead['priority']}] {lead['label']}", f"Why: {lead['why']}"]

        if layout_mode == "compact":
            lines.append("Test next:")
            lines.extend(_bullet_lines(lead["tests"], limit=3))
        else:
            lines.append(f"Test next: {'; '.join(lead['tests'][:3])}")

        lines.append(f"Success signal: {lead['success']}")

        if lead["evidence"]:
            lines.append(f"Scan evidence: {lead['evidence']}")

        if lead["examples"]:
            formatted_examples = [
                _format_lead_url(url, max_length=_lead_url_max_length())
                for url in lead["examples"][:2]
            ]
            if layout_mode == "compact":
                lines.append("Examples:")
                lines.extend(_bullet_lines(formatted_examples))
            else:
                lines.append(f"Examples: {', '.join(formatted_examples)}")

        RESULTS_CONSOLE.print(
            Panel(
                "\n".join(lines),
                border_style="magenta"
            )
        )


def _render_bug_bounty_leads(findings_list, workflow_context=None):
    workflow_context = workflow_context or {}
    layout_mode = _output_layout_mode()
    discovered_urls = workflow_context.get("discovered_urls", []) or workflow_context.get("selected_urls", []) or []
    endpoint_leads = _build_endpoint_leads(discovered_urls)

    RESULTS_CONSOLE.print()
    RESULTS_CONSOLE.print("=== Bug Bounty Leads ===")

    summary_table = Table(show_header=False, box=None, pad_edge=False)
    summary_table.add_column(style="bold cyan")
    summary_table.add_column()
    summary_table.add_row("Discovered URLs", str(len(discovered_urls)))
    summary_table.add_row("Prioritized endpoints", str(len(endpoint_leads)))
    summary_table.add_row(
        "High priority",
        str(sum(1 for lead in endpoint_leads if lead["priority"] == "HIGH"))
    )

    RESULTS_CONSOLE.print(
        Panel(
            summary_table,
            title="Lead Summary",
            border_style="yellow"
        )
    )

    if endpoint_leads and layout_mode == "compact":
        for lead in endpoint_leads:
            RESULTS_CONSOLE.print(
                Panel(
                    "\n".join([
                        f"Endpoint: {lead['display_url']}",
                        f"Category: {lead['category']}",
                        "Manual test ideas:",
                        *_bullet_lines(
                            lead["suggestions"],
                            limit=None if lead["priority"] == "HIGH" else 1
                        )
                    ]),
                    title=f"{lead['priority']} Lead",
                    border_style="yellow"
                )
            )

    elif endpoint_leads:
        endpoint_table = Table(
            box=box.SIMPLE_HEAVY,
            header_style="bold yellow",
            pad_edge=False,
            collapse_padding=True
        )
        endpoint_table.add_column("Priority", no_wrap=True, width=8)
        endpoint_table.add_column(
            "Category",
            no_wrap=True,
            width=20 if layout_mode == "wide" else 16
        )
        endpoint_table.add_column(
            "Endpoint",
            min_width=28 if layout_mode == "wide" else 22,
            max_width=60 if layout_mode == "wide" else 42,
            overflow="fold"
        )
        endpoint_table.add_column(
            "Manual Test Ideas",
            min_width=28 if layout_mode == "wide" else 20,
            max_width=72 if layout_mode == "wide" else 46,
            overflow="fold"
        )

        for lead in endpoint_leads:
            suggestion_text = (
                "\n".join(f"- {item}" for item in lead["suggestions"])
                if lead["priority"] == "HIGH"
                else "\n".join(f"- {item}" for item in lead["suggestions"][:1])
            )

            endpoint_table.add_row(
                lead["priority"],
                lead["category"],
                lead["display_url"],
                suggestion_text
            )

        RESULTS_CONSOLE.print(
            Panel(
                endpoint_table,
                title="Prioritized Endpoints",
                border_style="yellow"
            )
        )

    normalized_findings = [
        _normalize_finding_for_terminal(finding)
        for finding in findings_list
    ]

    if normalized_findings and layout_mode == "compact":
        for finding in normalized_findings:
            why_text, next_text = _finding_guidance(finding)
            title = finding["vuln_type"]

            if finding["parameter"]:
                title = f"{title} | {finding['parameter']}"

            RESULTS_CONSOLE.print(
                Panel(
                    "\n".join([
                        f"Why it matters: {why_text}",
                        f"What to test next: {next_text}"
                    ]),
                    title=title,
                    border_style="yellow"
                )
            )

    elif normalized_findings:
        guidance_table = Table(
            box=box.SIMPLE_HEAVY,
            header_style="bold yellow",
            pad_edge=False,
            collapse_padding=True
        )
        guidance_table.add_column(
            "Finding",
            min_width=20,
            max_width=32 if layout_mode == "wide" else 26,
            overflow="fold"
        )
        guidance_table.add_column(
            "Why it matters",
            min_width=24,
            max_width=56 if layout_mode == "wide" else 42,
            overflow="fold"
        )
        guidance_table.add_column(
            "What to test next",
            min_width=24,
            max_width=56 if layout_mode == "wide" else 42,
            overflow="fold"
        )

        for finding in normalized_findings:
            why_text, next_text = _finding_guidance(finding)
            finding_label = finding["vuln_type"]

            if finding["parameter"]:
                finding_label = f"{finding_label}\n{finding['parameter']}"

            guidance_table.add_row(
                finding_label,
                why_text,
                next_text
            )

        RESULTS_CONSOLE.print(
            Panel(
                guidance_table,
                title="Finding Follow-Up",
                border_style="yellow"
            )
        )

    quick_hints = [
        "Start with HIGH priority endpoints before broad manual browsing.",
        "Replay discovered API and auth requests with modified IDs, tokens, and roles.",
        "Use static files and docs endpoints to map hidden routes before manual testing."
    ]

    RESULTS_CONSOLE.print(
        Panel(
            "\n".join(f"- {hint}" for hint in quick_hints),
            title="Quick Hints",
            border_style="yellow"
        )
    )


def _render_terminal_findings(scan_id, findings_list):
    layout_mode = _output_layout_mode()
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

    if layout_mode == "compact":
        for index, finding in enumerate(normalized_findings, start=1):
            risk_conf = "-"
            if finding["risk"] or finding["confidence"]:
                risk_conf = f"{finding['risk'] or '-'} / {finding['confidence'] or '-'}"

            lines = [
                f"Severity: {finding['severity'] or '-'}",
                f"Detail: {finding['parameter'] or '-'}",
                f"Risk/Conf: {risk_conf}",
                f"URL: {finding['url'] or '-'}"
            ]

            if finding["payload"]:
                lines.append(f"Payload: {finding['payload']}")

            if finding["evidence"]:
                lines.append(f"Evidence: {finding['evidence']}")

            if finding["payload"] and finding["url"]:
                lines.append(f'Reproduce: curl "{finding["url"]}"')

            RESULTS_CONSOLE.print(
                Panel(
                    "\n".join(lines),
                    title=f"Finding {index}: {finding['vuln_type']}",
                    subtitle=finding["severity"] or None,
                    border_style="cyan"
                )
            )

        return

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


def _render_license_status(status, title="License Status"):
    status_table = Table(show_header=False, box=None, pad_edge=False)
    status_table.add_column(style="bold cyan")
    status_table.add_column(overflow="fold")

    state = str(getattr(status, "state", "") or status.reason or "").lower()
    if state not in {"valid", "missing", "invalid", "expired", "dev", "tester"}:
        state = "valid" if status.valid else "invalid"
    if status.valid and str(status.tier or "").lower() == "tester":
        state = "tester"

    if state == "dev":
        mode = "Development/Test"
    elif state == "tester":
        mode = "Tester"
    elif state == "valid":
        mode = "Licensed"
    elif state == "missing":
        mode = "Tester (no license found)"
    elif state == "expired":
        mode = "Expired"
    else:
        mode = "Unlicensed"

    display_state = "VALID" if state == "tester" else state.upper()
    access_policy = LicenseManager().get_module_access_policy(status)

    status_table.add_row("Status", display_state)
    status_table.add_row("Mode", mode)
    status_table.add_row("Module access", access_policy.get("module_access", "Core + selected safe modules"))
    if status.tier:
        status_table.add_row("Tier", status.tier.upper())
    if status.expires_at:
        status_table.add_row("Expires", status.expires_at)
    elif status.valid:
        status_table.add_row("Expires", "perpetual")
    if status.license_id:
        status_table.add_row("License ID", status.license_id)
    if status.customer:
        status_table.add_row("Customer", status.customer)
    if status.issued_at:
        status_table.add_row("Issued", status.issued_at)
    if status.last_seen_at:
        status_table.add_row("Last validated", status.last_seen_at)
    status_table.add_row("Source", status.source)
    if status.source == "license file":
        status_table.add_row("Storage", status.storage_path)
    elif not status.valid:
        status_table.add_row("License file", status.storage_path)

    if status.message:
        status_table.add_row("Message", status.message)

    if not status.valid:
        if state == "missing":
            hint = "Run 'sentinelhunter license activate <key>' to activate a license."
        elif state == "expired":
            hint = "Request a renewed key, then run 'sentinelhunter license activate <key>'."
        else:
            hint = "Check the key, then run 'sentinelhunter license activate <key>'."
        status_table.add_row("Next step", hint)
        status_table.add_row("Check", "Run 'sentinelhunter license status' to check your license.")

    RESULTS_CONSOLE.print(
        Panel(
            status_table,
            title=title,
            border_style="cyan" if status.valid else "red"
        )
    )


def _render_license_requirement(status):
    body_lines = [
        "A valid SentinelHunter license is required before scanning.",
        status.message,
        "",
        "Run 'sentinelhunter license status' to check your license.",
        "Run 'sentinelhunter license activate <key>' to activate a license."
    ]

    RESULTS_CONSOLE.print(
        Panel(
            "\n".join(body_lines),
            title="License Required",
            border_style="red"
        )
    )


def _resolve_issue_duration(args):
    return getattr(args, "duration", None) or getattr(args, "days_valid", None)


def _write_issued_license_metadata(output_path, license_type, payload, raw_key):
    if not output_path:
        return None

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    metadata = {
        "license_type": license_type,
        "tier": payload.get("tier"),
        "name": payload.get("customer"),
        "license_id": payload.get("license_id"),
        "issued_at": payload.get("issued_at"),
        "expires_at": payload.get("expires_at"),
        "issued_by": payload.get("issued_by"),
        "key": raw_key,
    }
    output_file.write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8"
    )
    return output_file


def _render_issued_license(title, subtitle, license_type, name_label, payload, raw_key, output_path=None):
    detail_table = Table(show_header=False, box=None, pad_edge=False)
    detail_table.add_column(style="bold cyan")
    detail_table.add_column(overflow="fold")
    detail_table.add_row("Message", f"{license_type} license generated.")
    detail_table.add_row("License type", license_type)
    detail_table.add_row("Tier", str(payload.get("tier") or "").upper())
    detail_table.add_row(name_label, str(payload.get("customer") or ""))
    detail_table.add_row("License ID", str(payload.get("license_id") or ""))
    detail_table.add_row("Issued", str(payload.get("issued_at") or ""))
    detail_table.add_row("Expires", str(payload.get("expires_at") or ""))
    detail_table.add_row("Key", raw_key)

    if output_path:
        detail_table.add_row("Saved metadata", str(output_path))

    RESULTS_CONSOLE.print(
        Panel(
            detail_table,
            title=title,
            subtitle=subtitle,
            border_style="yellow"
        )
    )
    sys.stdout.write("Copy the full key below for activation.\n")
    sys.stdout.write(f"Full Key: {raw_key}\n")


def _handle_license_command(args):
    manager = LicenseManager()

    if args.license_command == "status":
        _render_license_status(manager.get_status())
        return 0

    if args.license_command == "issue-dev":
        try:
            raw_key, payload = manager.issue_development_key(
                customer=args.customer,
                tier=args.tier,
                days_valid=_resolve_issue_duration(args)
            )
        except ValueError as exc:
            RESULTS_CONSOLE.print(
                Panel(
                    str(exc),
                    title="Development Test License",
                    border_style="red"
                )
            )
            return 1

        try:
            output_path = _write_issued_license_metadata(
                getattr(args, "output", None),
                "Development Test",
                payload,
                raw_key,
            )
        except OSError as exc:
            RESULTS_CONSOLE.print(Panel(str(exc), title="Development Test License", border_style="red"))
            return 1

        if args.plain:
            sys.stdout.write(raw_key)
            sys.stdout.write("\n")
            return 0

        _render_issued_license(
            "Development Test License",
            "For development/testing only",
            "Development Test",
            "Customer",
            payload,
            raw_key,
            output_path=output_path,
        )
        return 0

    if args.license_command == "issue-tester":
        try:
            raw_key, payload = manager.issue_tester_key(
                tester=args.tester,
                days_valid=_resolve_issue_duration(args)
            )
        except ValueError as exc:
            RESULTS_CONSOLE.print(
                Panel(
                    str(exc),
                    title="Tester License",
                    border_style="red"
                )
            )
            return 1

        try:
            output_path = _write_issued_license_metadata(
                getattr(args, "output", None),
                "Tester",
                payload,
                raw_key,
            )
        except OSError as exc:
            RESULTS_CONSOLE.print(Panel(str(exc), title="Tester License", border_style="red"))
            return 1

        if args.plain:
            sys.stdout.write(raw_key)
            sys.stdout.write("\n")
            return 0

        _render_issued_license(
            "Tester License",
            "For private evaluation only",
            "Tester",
            "Tester",
            payload,
            raw_key,
            output_path=output_path,
        )
        return 0

    if args.license_command == "issue-paid":
        try:
            raw_key, payload = manager.issue_paid_key(
                customer=args.customer,
                tier=args.tier,
                days_valid=_resolve_issue_duration(args)
            )
        except ValueError as exc:
            RESULTS_CONSOLE.print(
                Panel(
                    str(exc),
                    title="Paid/Private License",
                    border_style="red"
                )
            )
            return 1

        try:
            output_path = _write_issued_license_metadata(
                getattr(args, "output", None),
                "Paid/Private",
                payload,
                raw_key,
            )
        except OSError as exc:
            RESULTS_CONSOLE.print(Panel(str(exc), title="Paid/Private License", border_style="red"))
            return 1

        if args.plain:
            sys.stdout.write(raw_key)
            sys.stdout.write("\n")
            return 0

        _render_issued_license(
            "Paid/Private License",
            "For paid/private customer delivery",
            "Paid/Private",
            "Customer",
            payload,
            raw_key,
            output_path=output_path,
        )
        return 0

    if args.license_command == "activate":
        raw_key = str(args.key or "").strip()

        if not raw_key:
            raw_key = RESULTS_CONSOLE.input("License key: ").strip()

        if not raw_key:
            RESULTS_CONSOLE.print(
                Panel(
                    "A license key is required for activation.",
                    title="License Activation",
                    border_style="red"
                )
            )
            return 1

        status = manager.activate(raw_key)
        if not status.valid:
            _render_license_status(status, title="License Activation Failed")
            return 1

        _render_license_status(status, title="License Activated")
        return 0

    RESULTS_CONSOLE.print("Use `sentinelhunter license --help` for available license commands.")
    return 1


def _render_bundle_inspect(summary):
    detail_table = Table(show_header=False, box=None, pad_edge=False)
    detail_table.add_column(style="bold cyan")
    detail_table.add_column(overflow="fold")
    detail_table.add_row("Bundle", str(summary.get("bundle_path") or ""))
    detail_table.add_row("Scan ID", str(summary.get("scan_id") or ""))
    detail_table.add_row("Target", str(summary.get("target") or ""))
    detail_table.add_row("Preset", str(summary.get("preset") or "none"))
    detail_table.add_row("Review state", str(summary.get("review_state") or ""))
    detail_table.add_row("Delivery ready", str(summary.get("delivery_ready")))
    detail_table.add_row("Handoff ready", str(summary.get("handoff_ready")))
    detail_table.add_row("Primary artifact", str(summary.get("primary_artifact") or ""))
    detail_table.add_row("Validated findings", str(summary.get("validated_findings") or 0))
    detail_table.add_row("Validated auth findings", str(summary.get("validated_auth_findings") or 0))
    detail_table.add_row("Suppressed findings", str(summary.get("suppressed_findings") or 0))
    integrity = summary.get("integrity") or {}
    detail_table.add_row(
        "Integrity",
        f"verified={integrity.get('verified')} files_checked={integrity.get('files_checked')}"
    )
    if summary.get("archive_path"):
        detail_table.add_row("Archive", str(summary.get("archive_path")))

    RESULTS_CONSOLE.print(
        Panel(
            detail_table,
            title="Delivery Bundle Status",
            border_style="cyan" if summary.get("handoff_ready") else "yellow"
        )
    )


def _handle_bundle_command(args):
    if args.bundle_command == "inspect":
        try:
            from core.reporting.delivery_bundle import inspect_delivery_bundle

            summary = inspect_delivery_bundle(args.bundle_path)
        except ValueError as exc:
            RESULTS_CONSOLE.print(
                Panel(str(exc), title="Bundle Inspect Failed", border_style="red")
            )
            return 1

        _render_bundle_inspect(summary)
        return 0

    RESULTS_CONSOLE.print("Use `sentinelhunter bundle --help` for available bundle commands.")
    return 1


def _parse_filter_bool(value):
    if value is None:
        return None
    lowered = str(value).strip().lower()
    if lowered in ("true", "yes", "1"):
        return True
    if lowered in ("false", "no", "0"):
        return False
    raise ValueError("Expected true or false.")


def _render_runs_list(runs, title="Run Registry"):
    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("Run ID", overflow="fold")
    table.add_column("Target", overflow="fold")
    table.add_column("Preset")
    table.add_column("Review")
    table.add_column("Ready")
    table.add_column("Validated", justify="right")
    table.add_column("Bundle", overflow="fold")

    for run in runs:
        table.add_row(
            str(run.get("run_id") or ""),
            str(run.get("target") or ""),
            str(run.get("preset") or "none"),
            str(run.get("review_state") or ""),
            str(run.get("delivery_ready")),
            str(run.get("validated_findings") or 0),
            str(run.get("bundle_path") or ""),
        )

    RESULTS_CONSOLE.print(Panel(table, title=title, border_style="cyan"))


def _render_run_detail(run):
    detail_table = Table(show_header=False, box=None, pad_edge=False)
    detail_table.add_column(style="bold cyan")
    detail_table.add_column(overflow="fold")
    detail_table.add_row("Run ID", str(run.get("run_id") or ""))
    detail_table.add_row("Target", str(run.get("target") or ""))
    detail_table.add_row("Timestamp", str(run.get("timestamp") or ""))
    detail_table.add_row("Preset", str(run.get("preset") or "none"))
    detail_table.add_row("Mode", str(run.get("mode") or ""))
    detail_table.add_row("Safe mode", str(run.get("safe_mode")))
    detail_table.add_row("Review state", str(run.get("review_state") or ""))
    detail_table.add_row("Delivery ready", str(run.get("delivery_ready")))
    detail_table.add_row("Handoff ready", str(run.get("handoff_ready")))
    detail_table.add_row("Validated findings", str(run.get("validated_findings") or 0))
    detail_table.add_row("Validated auth findings", str(run.get("validated_auth_findings") or 0))
    detail_table.add_row("Suppressed findings", str(run.get("suppressed_findings") or 0))
    detail_table.add_row("Bundle", str(run.get("bundle_path") or ""))
    detail_table.add_row("Primary artifact", str(run.get("primary_artifact_path") or ""))
    if run.get("archive_path"):
        detail_table.add_row("Archive", str(run.get("archive_path")))

    RESULTS_CONSOLE.print(Panel(detail_table, title="Run Detail", border_style="cyan"))


def _handle_runs_command(args):
    try:
        from core.product_registry import (
            cleanup_candidates,
            export_registry,
            generate_dashboard,
            get_run,
            import_registry,
            list_runs,
            load_product_profiles,
        )

        registry_path = getattr(args, "registry_path", None)

        if args.runs_command == "list":
            runs = list_runs(
                registry_path=registry_path,
                review_state=getattr(args, "review_state", None),
                preset=getattr(args, "preset", None),
                target=getattr(args, "target", None),
                delivery_ready=_parse_filter_bool(getattr(args, "delivery_ready", None)),
                include_archived=getattr(args, "include_archived", False),
            )
            _render_runs_list(runs, title=f"Run Registry ({len(runs)} shown)")
            return 0

        if args.runs_command == "detail":
            _render_run_detail(get_run(args.run_id, registry_path=registry_path))
            return 0

        if args.runs_command == "export":
            filters = {
                "review_state": getattr(args, "review_state", None),
                "preset": getattr(args, "preset", None),
                "target": getattr(args, "target", None),
                "delivery_ready": _parse_filter_bool(getattr(args, "delivery_ready", None)),
                "include_archived": getattr(args, "include_archived", False),
            }
            destination, count = export_registry(
                args.destination,
                registry_path=registry_path,
                filters=filters,
            )
            RESULTS_CONSOLE.print(f"Exported {count} run records to {destination}")
            return 0

        if args.runs_command == "import":
            path, count = import_registry(args.source, registry_path=registry_path)
            RESULTS_CONSOLE.print(f"Imported {count} run records into {path}")
            return 0

        if args.runs_command == "dashboard":
            output_path, count = generate_dashboard(
                output_path=getattr(args, "output", None),
                registry_path=registry_path,
                limit=getattr(args, "limit", 50),
            )
            RESULTS_CONSOLE.print(f"Generated run index for {count} runs: {output_path}")
            return 0

        if args.runs_command == "cleanup":
            candidates = cleanup_candidates(
                registry_path=registry_path,
                older_than_days=getattr(args, "older_than_days", None),
                review_state=getattr(args, "review_state", None),
                delivery_ready=_parse_filter_bool(getattr(args, "delivery_ready", None)),
                mark_archived=getattr(args, "mark_archived", False),
            )
            _render_runs_list(candidates, title=f"Cleanup Candidates ({len(candidates)} shown)")
            if getattr(args, "mark_archived", False):
                RESULTS_CONSOLE.print(f"Marked {len(candidates)} run records as archived.")
            return 0

        if args.runs_command == "profiles":
            profiles, profile_path = load_product_profiles(getattr(args, "profiles_file", None))
            table = Table(box=box.SIMPLE_HEAVY)
            table.add_column("Profile")
            table.add_column("Preset")
            table.add_column("Review")
            table.add_column("Bundle")
            table.add_column("Zip")
            for name, profile in sorted(profiles.items()):
                table.add_row(
                    str(name),
                    str(profile.get("preset") or profile.get("engagement_preset") or ""),
                    str(profile.get("review_state") or ""),
                    str(profile.get("delivery_bundle")),
                    str(profile.get("export_zip")),
                )
            RESULTS_CONSOLE.print(Panel(table, title=f"Product Profiles: {profile_path}", border_style="cyan"))
            return 0

    except ValueError as exc:
        RESULTS_CONSOLE.print(Panel(str(exc), title="Run Registry", border_style="red"))
        return 1

    RESULTS_CONSOLE.print("Use `sentinelhunter runs --help` for available run commands.")
    return 1


def _render_workspace_inspect(summary):
    detail_table = Table(show_header=False, box=None, pad_edge=False)
    detail_table.add_column(style="bold cyan")
    detail_table.add_column(overflow="fold")
    detail_table.add_row("Archive", str(summary.get("archive_path") or ""))
    detail_table.add_row("Schema", str(summary.get("workspace_schema_version") or ""))
    detail_table.add_row("Run count", str(summary.get("run_count") or 0))
    detail_table.add_row("Run IDs", ", ".join(str(item) for item in summary.get("run_ids") or []))
    detail_table.add_row("Targets", ", ".join(str(item) for item in summary.get("targets") or []))
    detail_table.add_row("Presets", ", ".join(str(item) for item in summary.get("presets") or []))
    detail_table.add_row("Validated findings", str(summary.get("validated_findings") or 0))
    detail_table.add_row("Validated auth findings", str(summary.get("validated_auth_findings") or 0))
    detail_table.add_row("Suppressed findings", str(summary.get("suppressed_findings") or 0))
    integrity = summary.get("integrity") or {}
    detail_table.add_row(
        "Integrity",
        f"verified={integrity.get('verified')} files_checked={integrity.get('files_checked')}"
    )
    unavailable = [
        path for path, available in (summary.get("bundle_availability") or {}).items()
        if not available
    ]
    detail_table.add_row("Bundle availability", "ok" if not unavailable else f"missing={len(unavailable)}")

    RESULTS_CONSOLE.print(
        Panel(
            detail_table,
            title="Portable Workspace",
            border_style="cyan" if integrity.get("verified") and not unavailable else "yellow"
        )
    )


def _handle_workspace_command(args):
    try:
        from core.workspace_portability import (
            export_workspace,
            import_workspace,
            inspect_workspace_archive,
        )

        if args.workspace_command == "export":
            run_ids = getattr(args, "run_id", None) or []
            summary = export_workspace(
                args.archive,
                registry_path=getattr(args, "registry_path", None),
                run_ids=run_ids,
                filters={
                    "review_state": getattr(args, "review_state", None),
                    "preset": getattr(args, "preset", None),
                    "target": getattr(args, "target", None),
                    "delivery_ready": _parse_filter_bool(getattr(args, "delivery_ready", None)),
                    "include_archived": getattr(args, "include_archived", False),
                },
            )
            RESULTS_CONSOLE.print(
                f"Exported {summary.get('run_count')} runs to {summary.get('archive_path')} "
                f"(integrity_verified={summary.get('integrity', {}).get('verified')})"
            )
            return 0

        if args.workspace_command == "import":
            summary = import_workspace(
                args.archive,
                destination_dir=getattr(args, "destination_dir", "imported_workspaces"),
                registry_path=getattr(args, "registry_path", None),
            )
            RESULTS_CONSOLE.print(
                f"Imported {summary.get('run_count')} runs into {summary.get('registry_path')} "
                f"from {summary.get('workspace_path')}"
            )
            return 0

        if args.workspace_command == "inspect":
            _render_workspace_inspect(inspect_workspace_archive(args.archive))
            return 0

    except ValueError as exc:
        RESULTS_CONSOLE.print(Panel(str(exc), title="Workspace", border_style="red"))
        return 1

    RESULTS_CONSOLE.print("Use `sentinelhunter workspace --help` for available workspace commands.")
    return 1


def main():

    # --------------------------------
    # BANNER DISPLAY
    # --------------------------------
    if not _should_suppress_banner(sys.argv):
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
            "  sentinelhunter license status\n"
            "  sentinelhunter license issue-dev --customer \"Local Test\"\n"
            "  sentinelhunter license issue-tester --tester \"Private Tester\"\n"
            "  sentinelhunter license issue-paid --customer \"Customer Name\" --tier pro\n"
            "  sentinelhunter license activate <key>\n"
            "  sentinelhunter scan -u https://target.com -m balanced --print-findings\n"
            "  sentinelhunter scan -u https://target.com --no-crawl --features core,misconfig\n"
            "  sentinelhunter scan -u https://target.com -m deep --report-formats html\n"
            "Note: replace placeholder text with a real URL. Do not type https://<target> in Windows shells."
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

    license_parser = subparsers.add_parser(
        "license",
        help="Show or store local license information",
        description=(
            "Show local SentinelHunter license status or store a license key for scan access."
        ),
        formatter_class=argparse.RawTextHelpFormatter
    )
    license_subparsers = license_parser.add_subparsers(dest="license_command")

    license_subparsers.add_parser(
        "status",
        help="Show current license status",
        description="Show the current SentinelHunter license status."
    )

    activate_parser = license_subparsers.add_parser(
        "activate",
        help="Store a license key in user space",
        description="Store a SentinelHunter license key in user space for future scan runs."
    )
    activate_parser.add_argument(
        "key",
        nargs="?",
        help="License key to store locally"
    )

    issue_dev_parser = license_subparsers.add_parser(
        "issue-dev",
        help="Issue a development-only test key",
        description=(
            "Issue a development-only test license key for local workflow validation.\n"
            "This command is for development/testing only."
        ),
        formatter_class=argparse.RawTextHelpFormatter
    )
    issue_dev_parser.add_argument(
        "--customer",
        default="Development Test",
        help="Customer label for the development test license"
    )
    issue_dev_parser.add_argument(
        "--tier",
        choices=sorted(LicenseManager.PAID_TIERS),
        default="pro",
        help="Paid tier to encode in the development test license"
    )
    issue_dev_parser.add_argument(
        "--days-valid",
        default=30,
        help="Duration before the development test license expires; accepts values such as 5m, 2h, 30, or 30d (default: 30 days)"
    )
    issue_dev_parser.add_argument(
        "--duration",
        help="Duration alias for --days-valid, such as 5m, 30m, 2h, 14d, or 365d"
    )
    issue_dev_parser.add_argument(
        "--plain",
        action="store_true",
        help="Print only the generated development test key"
    )
    issue_dev_parser.add_argument(
        "--output",
        help="Optional JSON path for generated key metadata"
    )

    issue_tester_parser = license_subparsers.add_parser(
        "issue-tester",
        help="Issue a private tester key",
        description=(
            "Issue a private tester license key for controlled evaluation.\n"
            "Tester keys activate normal scan access but remain distinct from paid/pro licenses."
        ),
        formatter_class=argparse.RawTextHelpFormatter
    )
    issue_tester_parser.add_argument(
        "--tester",
        "--customer",
        dest="tester",
        default="Private Tester",
        help="Tester or customer label for the tester license"
    )
    issue_tester_parser.add_argument(
        "--days-valid",
        default=14,
        help="Duration before the tester license expires; accepts values such as 5m, 2h, 14, or 14d (default: 14 days)"
    )
    issue_tester_parser.add_argument(
        "--duration",
        help="Duration alias for --days-valid, such as 5m, 30m, 2h, 14d, or 365d"
    )
    issue_tester_parser.add_argument(
        "--plain",
        action="store_true",
        help="Print only the generated tester key"
    )
    issue_tester_parser.add_argument(
        "--output",
        help="Optional JSON path for generated key metadata"
    )

    issue_paid_parser = license_subparsers.add_parser(
        "issue-paid",
        help="Issue a paid/private customer key",
        description=(
            "Issue an offline paid/private customer license key.\n"
            "Use this for pro, private, commercial, or enterprise customer delivery."
        ),
        formatter_class=argparse.RawTextHelpFormatter
    )
    issue_paid_parser.add_argument(
        "--customer",
        required=True,
        help="Customer or organization label for the paid/private license"
    )
    issue_paid_parser.add_argument(
        "--tier",
        choices=sorted(LicenseManager.PAID_TIERS),
        default="pro",
        help="Paid/private tier to encode: pro, private, commercial, or enterprise"
    )
    issue_paid_parser.add_argument(
        "--days-valid",
        default=365,
        help="Duration before the paid/private license expires; accepts values such as 2h, 30d, 365, or 365d (default: 365 days)"
    )
    issue_paid_parser.add_argument(
        "--duration",
        help="Duration alias for --days-valid, such as 5m, 2h, 30d, 90d, or 365d"
    )
    issue_paid_parser.add_argument(
        "--plain",
        action="store_true",
        help="Print only the generated paid/private key"
    )
    issue_paid_parser.add_argument(
        "--output",
        help="Optional JSON path for generated key metadata"
    )

    bundle_parser = subparsers.add_parser(
        "bundle",
        help="Inspect service delivery bundles",
        description="Inspect an existing SentinelHunter delivery bundle without running a scan.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    bundle_subparsers = bundle_parser.add_subparsers(dest="bundle_command")
    inspect_parser = bundle_subparsers.add_parser(
        "inspect",
        help="Show readiness, review state, and integrity for a delivery bundle",
        description="Show readiness, review state, and integrity for a delivery bundle."
    )
    inspect_parser.add_argument(
        "bundle_path",
        help="Path to a sentinelhunter_<scan_id> delivery bundle directory"
    )

    runs_parser = subparsers.add_parser(
        "runs",
        help="List, inspect, export, and manage saved product run records",
        description="Work with the local SentinelHunter run registry.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    runs_subparsers = runs_parser.add_subparsers(dest="runs_command")

    list_runs_parser = runs_subparsers.add_parser("list", help="List saved runs")
    list_runs_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")
    list_runs_parser.add_argument("--review-state")
    list_runs_parser.add_argument("--preset")
    list_runs_parser.add_argument("--target")
    list_runs_parser.add_argument("--delivery-ready", choices=["true", "false"])
    list_runs_parser.add_argument("--include-archived", action="store_true")

    detail_run_parser = runs_subparsers.add_parser("detail", help="Show details for one saved run")
    detail_run_parser.add_argument("run_id")
    detail_run_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")

    export_runs_parser = runs_subparsers.add_parser("export", help="Export sanitized run registry records")
    export_runs_parser.add_argument("destination")
    export_runs_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")
    export_runs_parser.add_argument("--review-state")
    export_runs_parser.add_argument("--preset")
    export_runs_parser.add_argument("--target")
    export_runs_parser.add_argument("--delivery-ready", choices=["true", "false"])
    export_runs_parser.add_argument("--include-archived", action="store_true")

    import_runs_parser = runs_subparsers.add_parser("import", help="Import sanitized run registry records")
    import_runs_parser.add_argument("source")
    import_runs_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")

    dashboard_parser = runs_subparsers.add_parser("dashboard", help="Generate a local HTML run index")
    dashboard_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")
    dashboard_parser.add_argument("--output", default=".sentinelhunter/run_index.html")
    dashboard_parser.add_argument("--limit", type=int, default=50)

    cleanup_parser = runs_subparsers.add_parser("cleanup", help="List or archive old registry records")
    cleanup_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")
    cleanup_parser.add_argument("--older-than-days", type=int)
    cleanup_parser.add_argument("--review-state")
    cleanup_parser.add_argument("--delivery-ready", choices=["true", "false"])
    cleanup_parser.add_argument("--mark-archived", action="store_true")

    profiles_parser = runs_subparsers.add_parser("profiles", help="List product profiles")
    profiles_parser.add_argument("--profiles-file", default="configs/product_profiles.json")

    workspace_parser = subparsers.add_parser(
        "workspace",
        help="Export, import, and inspect portable workspaces",
        description="Package registry records plus delivery bundles for cross-environment handoff.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    workspace_subparsers = workspace_parser.add_subparsers(dest="workspace_command")

    workspace_export_parser = workspace_subparsers.add_parser(
        "export",
        help="Export selected or filtered runs into a portable workspace zip"
    )
    workspace_export_parser.add_argument("archive")
    workspace_export_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")
    workspace_export_parser.add_argument("--run-id", action="append")
    workspace_export_parser.add_argument("--review-state")
    workspace_export_parser.add_argument("--preset")
    workspace_export_parser.add_argument("--target")
    workspace_export_parser.add_argument("--delivery-ready", choices=["true", "false"])
    workspace_export_parser.add_argument("--include-archived", action="store_true")

    workspace_import_parser = workspace_subparsers.add_parser(
        "import",
        help="Import and rehydrate a portable workspace zip"
    )
    workspace_import_parser.add_argument("archive")
    workspace_import_parser.add_argument("--destination-dir", default="imported_workspaces")
    workspace_import_parser.add_argument("--registry-path", default=".sentinelhunter/run_registry.json")

    workspace_inspect_parser = workspace_subparsers.add_parser(
        "inspect",
        help="Inspect a portable workspace zip without importing it"
    )
    workspace_inspect_parser.add_argument("archive")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run the stabilized core scan pipeline",
        description=(
            "Run the stabilized core scan pipeline.\n"
            "A valid SentinelHunter license is required before scan execution.\n"
            "By default this runs passive, active, and enrichment stages.\n"
            "Optional external modules remain disabled unless --enable-modules or --features modules is set.\n"
            "Use --config for repeatable packaged scan settings; explicit CLI flags override config values."
        ),
        formatter_class=argparse.RawTextHelpFormatter
    )

    scan_parser.add_argument(
        "--config",
        help="Load repeatable scan settings from a JSON config file"
    )

    scan_parser.add_argument(
        "--engagement-preset",
        "--preset",
        dest="engagement_preset",
        help=ENGAGEMENT_PRESET_HELP
    )

    scan_parser.add_argument(
        "--product-profile",
        help="Apply a named product profile from --profiles-file"
    )

    scan_parser.add_argument(
        "--profiles-file",
        default="configs/product_profiles.json",
        help="JSON file containing reusable product profiles"
    )

    scan_parser.add_argument(
        "-u", "--url",
        help="Target URL (http:// or https://). May also be supplied by --config."
    )

    scan_parser.add_argument(
        "-m", "--mode",
        choices=["quick", "balanced", "deep", "custom"],
        help=MODE_HELP
    )

    scan_parser.add_argument(
        "--custom-profile",
        choices=["quick", "balanced", "deep"],
        help="Behavior profile for --mode custom. Defaults to balanced if omitted."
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
        "--max-urls",
        type=int,
        help="Override the mode URL cap for this run"
    )

    scan_parser.add_argument(
        "--real-target-safe",
        action="store_true",
        help=(
            "Enable controlled real-target execution: requires a specific endpoint, "
            "forces quick mode, disables crawl, limits the scan to one URL, and uses conservative pacing."
        )
    )

    scan_parser.add_argument(
        "--bounty-mode",
        action="store_true",
        help=(
            "Enable low-noise bug bounty/VDP execution: narrow endpoint only, quick mode, "
            "crawl disabled, high-signal validation, and bounty-ready PoC output."
        )
    )

    scan_parser.add_argument(
        "--bounty-header",
        action="append",
        help="Apply a program-required researcher header, e.g. 'X-HackerOne-Research: <username>'"
    )

    scan_parser.add_argument(
        "--bounty-scope",
        action="append",
        help="Allowed bounty scope rule. Supports exact hosts, wildcard hosts like '*.example.com', or approved roots."
    )

    scan_parser.add_argument(
        "--bounty-max-rps",
        type=float,
        help="Bounty Mode request-rate ceiling. Values above 3 rps are capped in Bounty Mode."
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
        "--delivery-bundle",
        action="store_true",
        help="Create a sanitized service-delivery bundle after reports are generated"
    )

    scan_parser.add_argument(
        "--bundle-dir",
        default="delivery_bundles",
        help="Directory for delivery bundles when --delivery-bundle or a bundle preset is active"
    )

    scan_parser.add_argument(
        "--registry-path",
        default=".sentinelhunter/run_registry.json",
        help="Machine-readable run registry updated after delivery bundle generation"
    )

    scan_parser.add_argument(
        "--engagement-manifest",
        help="Load service engagement metadata from a JSON manifest"
    )

    scan_parser.add_argument(
        "--review-state",
        choices=["internal_review", "approved_for_client", "on_hold"],
        help="Delivery review state for generated bundles (default: internal_review)"
    )

    scan_parser.add_argument(
        "--pricing-tier",
        help="Optional service package or pricing tier label for bundle metadata"
    )

    scan_parser.add_argument(
        "--service-tags",
        help="Comma-separated internal service classification tags for bundle metadata"
    )

    scan_parser.add_argument(
        "--export-zip",
        action="store_true",
        help="Export the generated delivery bundle as a zip archive with checksum metadata"
    )

    scan_parser.add_argument(
        "--auth-header",
        action="append",
        help="Apply an authenticated header to all scan requests, e.g. 'Authorization: Bearer <token>'"
    )

    scan_parser.add_argument(
        "--auth-cookie",
        action="append",
        help="Apply authenticated cookies to all scan requests, e.g. 'session=abc123' or 'Cookie: session=abc123; csrf=xyz'"
    )

    scan_parser.add_argument(
        "--user-a-cookie",
        help="Apply authenticated cookies for auth-diff User A, e.g. 'session=abc123; csrf=xyz'"
    )

    scan_parser.add_argument(
        "--user-b-cookie",
        help="Apply authenticated cookies for auth-diff User B, e.g. 'session=def456; csrf=uvw'"
    )

    scan_parser.add_argument(
        "--auth-label",
        help="Optional scan-context label for manual comparison, e.g. 'User A'"
    )

    scan_parser.add_argument(
        "--out-dir",
        default="reports",
        help="Directory for generated report files when reports are enabled (default: reports)"
    )

    cli_custom_url_limit_supplied = any(
        token == "--max-urls" or str(token).startswith("--max-urls=")
        for token in sys.argv[1:]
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
        args.custom_url_limit = cli_custom_url_limit_supplied

    if not hasattr(args, "custom_url_limit"):
        args.custom_url_limit = False
    if not hasattr(args, "effective_mode"):
        args.effective_mode = None
    if not hasattr(args, "custom_profile"):
        args.custom_profile = None

    if args.command == "license":
        return _handle_license_command(args)

    if args.command == "bundle":
        return _handle_bundle_command(args)

    if args.command == "runs":
        return _handle_runs_command(args)

    if args.command == "workspace":
        return _handle_workspace_command(args)

    # --------------------------------
    # COMMAND CHECK
    # --------------------------------
    if args.command != "scan":
        parser.print_help()
        return 0

    try:
        scan_config_path = None

        if getattr(args, "config", None):
            scan_config, scan_config_path = load_scan_config(args.config)
            apply_scan_config(args, scan_config, scan_config_path)
            log_info(f"[CLI] Loaded scan config: {scan_config_path}")
        else:
            args.auth_context_profiles = None

        product_profile = None
        product_profile_path = None
        if getattr(args, "product_profile", None):
            from core.product_registry import resolve_product_profile

            product_profile, product_profile_path = resolve_product_profile(
                args.product_profile,
                getattr(args, "profiles_file", None),
            )
            apply_product_profile(args, product_profile)
            log_info(f"[CLI] Loaded product profile: {args.product_profile} from {product_profile_path}")

        if getattr(args, "engagement_preset", None):
            apply_engagement_preset(args, args.engagement_preset)

        engagement_manifest = None
        engagement_manifest_path = None
        if getattr(args, "engagement_manifest", None):
            from core.reporting.delivery_bundle import load_engagement_manifest

            engagement_manifest, engagement_manifest_path = load_engagement_manifest(
                args.engagement_manifest
            )
            log_info(f"[CLI] Loaded engagement manifest: {engagement_manifest_path}")
            if not getattr(args, "url", None):
                args.url = engagement_manifest.get("target") or engagement_manifest.get("url")
            if not getattr(args, "engagement_preset", None):
                args.engagement_preset = (
                    engagement_manifest.get("preset")
                    or engagement_manifest.get("engagement_preset")
                )
                if getattr(args, "engagement_preset", None):
                    apply_engagement_preset(args, args.engagement_preset)
            if not getattr(args, "review_state", None):
                args.review_state = engagement_manifest.get("review_state")
            if not getattr(args, "pricing_tier", None):
                args.pricing_tier = engagement_manifest.get("pricing_tier")
            if not getattr(args, "service_tags", None):
                tags = engagement_manifest.get("service_tags") or engagement_manifest.get("tags")
                if tags:
                    args.service_tags = ",".join(str(item) for item in tags) if isinstance(tags, list) else str(tags)
            if engagement_manifest.get("bundle_dir") and getattr(args, "bundle_dir", "delivery_bundles") == "delivery_bundles":
                args.bundle_dir = str(engagement_manifest.get("bundle_dir"))
            if engagement_manifest.get("out_dir") and getattr(args, "out_dir", "reports") == "reports":
                args.out_dir = str(engagement_manifest.get("out_dir"))
            bounty_section = engagement_manifest.get("bounty") if isinstance(engagement_manifest.get("bounty"), dict) else {}
            if not getattr(args, "bounty_mode", False):
                bounty_mode_value = (
                    engagement_manifest.get("bounty_mode")
                    if engagement_manifest.get("bounty_mode") is not None
                    else bounty_section.get("enabled")
                )
                if bounty_mode_value is not None:
                    args.bounty_mode = _coerce_config_bool(bounty_mode_value)
            if not getattr(args, "bounty_header", None):
                bounty_headers = (
                    engagement_manifest.get("bounty_header")
                    or engagement_manifest.get("researcher_header")
                    or bounty_section.get("headers")
                    or bounty_section.get("header")
                    or bounty_section.get("researcher_header")
                )
                args.bounty_header = _config_auth_headers(bounty_headers)
            if not getattr(args, "bounty_scope", None):
                bounty_scope = (
                    engagement_manifest.get("bounty_scope")
                    or engagement_manifest.get("scope_rules")
                    or engagement_manifest.get("allowed_scope")
                    or bounty_section.get("scope")
                    or bounty_section.get("scope_rules")
                    or bounty_section.get("allowed_scope")
                )
                args.bounty_scope = _normalize_bounty_scope_items(bounty_scope)
            if getattr(args, "bounty_max_rps", None) is None:
                bounty_rps = (
                    engagement_manifest.get("bounty_max_rps")
                    if engagement_manifest.get("bounty_max_rps") is not None
                    else bounty_section.get("max_rps")
                )
                if bounty_rps is not None:
                    args.bounty_max_rps = float(bounty_rps)
        else:
            engagement_manifest = None
            engagement_manifest_path = None
    except ValueError as exc:
        parser.error(str(exc))

    if getattr(args, "bounty_mode", False):
        apply_bounty_mode_overrides(args)

    license_context = {}

    set_verbose(getattr(args, "verbose", False))
    log_info(f"[DEBUG] Running scanner from: {__file__}")
    log_info("HARDENED SSRF DETECTOR ACTIVE")

    # --------------------------------
    # CLI GUI MODE SELECTOR
    # --------------------------------
    if getattr(args, "real_target_safe", False):
        apply_real_target_safe_overrides(args)
    elif not args.mode:
        selected_mode = select_mode()
        if selected_mode is None:
            return 0
        if isinstance(selected_mode, dict):
            args.mode = selected_mode.get("mode")
            args.effective_mode = selected_mode.get("effective_mode") or args.mode
            args.custom_profile = selected_mode.get("custom_profile")
            args.custom_url_limit = bool(selected_mode.get("custom_url_limit"))
            if (
                args.custom_url_limit
                and getattr(args, "max_urls", None) is None
                and selected_mode.get("max_urls") is not None
            ):
                args.max_urls = int(selected_mode.get("max_urls"))
        else:
            args.mode = selected_mode

    if not args.url:
        parser.error("scan requires -u/--url or a config file with 'target' or 'url'.")

    if getattr(args, "mode", None) == "custom":
        args.custom_url_limit = True
        args.custom_profile = str(
            getattr(args, "custom_profile", None)
            or getattr(args, "effective_mode", None)
            or "balanced"
        ).lower()
        args.effective_mode = args.custom_profile
    elif not getattr(args, "effective_mode", None):
        args.effective_mode = args.mode

    if args.mode not in ("quick", "balanced", "deep", "custom"):
        parser.error("scan mode must be one of: quick, balanced, deep, custom.")

    if args.effective_mode not in ("quick", "balanced", "deep"):
        parser.error("effective scan behavior must be one of: quick, balanced, deep.")

    if getattr(args, "custom_profile", None) and args.custom_profile not in CUSTOM_PROFILE_CHOICES:
        parser.error("custom profile must be one of: quick, balanced, deep.")

    if args.mode == "custom" and getattr(args, "max_urls", None) is None:
        parser.error("custom scan mode requires a positive --max-urls value.")

    # -----------------------------
    # URL VALIDATION (add this)
    # -----------------------------
    if "<" in str(args.url or "") or ">" in str(args.url or ""):
        RESULTS_CONSOLE.print(
            Panel(
                "\n".join([
                    "Replace placeholder text like 'https://<target>' with a real URL.",
                    "On Windows CMD and PowerShell, angle brackets are shell metacharacters and can cause confusing file/path errors."
                ]),
                title="Invalid URL Placeholder",
                border_style="red"
            )
        )
        return 1

    if not args.url.startswith(("http://", "https://")):
        RESULTS_CONSOLE.print(
            Panel(
                "Invalid URL. Example: https://target.com",
                title="Invalid URL",
                border_style="red"
            )
        )
        return 1

    if getattr(args, "bounty_mode", False):
        bounty_scope_ok, bounty_scope_reason = validate_bounty_scope(
            args.url,
            getattr(args, "bounty_scope", None)
        )
        if not bounty_scope_ok:
            RESULTS_CONSOLE.print(
                Panel(
                    "\n".join([
                        bounty_scope_reason,
                        "Bounty Mode only runs against explicitly allowed program scope.",
                        "Use --bounty-scope api.example.com or --bounty-scope https://api.example.com/v1/ for approved targets."
                    ]),
                    title="Bounty Scope Blocked",
                    border_style="red"
                )
            )
            return 1

    if getattr(args, "real_target_safe", False):
        safe_target_ok, safe_target_reason = validate_real_target_safe_target(args.url)
        if not safe_target_ok:
            RESULTS_CONSOLE.print(
                Panel(
                    "\n".join([
                        safe_target_reason,
                        "Real-target-safe mode requires a narrow endpoint, such as:",
                        "  https://api.example.com/v1/users/123",
                        "  https://app.example.com/account/profile",
                        "Use normal scan mode for authorized broader crawling."
                    ]),
                    title="Broad Target Blocked",
                    border_style="red"
                )
            )
            return 1

        apply_real_target_safe_overrides(args)

    try:
        selected_feature_groups = resolve_feature_groups(args.features)
        report_formats = resolve_report_formats(args.report, args.report_formats)
        if not report_formats:
            report_formats = ["json", "html"]
        if getattr(args, "delivery_bundle", False) and "json" not in report_formats:
            report_formats.insert(0, "json")
        auth_headers = resolve_auth_headers(getattr(args, "auth_header", None))
        auth_cookies = resolve_auth_cookies(getattr(args, "auth_cookie", None))
        cli_auth_context_profiles = build_cli_auth_context_profiles(
            getattr(args, "user_a_cookie", None),
            getattr(args, "user_b_cookie", None)
        )
        if cli_auth_context_profiles:
            auth_context_profiles = dict(getattr(args, "auth_context_profiles", None) or {})
            auth_context_profiles.update(cli_auth_context_profiles)
            args.auth_context_profiles = auth_context_profiles
        bounty_headers = resolve_auth_headers(getattr(args, "bounty_header", None))
    except ValueError as exc:
        parser.error(str(exc))

    modules_enabled = args.enable_modules or (
        selected_feature_groups is not None and "modules" in selected_feature_groups
    )
    if getattr(args, "bounty_mode", False) and modules_enabled:
        RESULTS_CONSOLE.print(
            Panel(
                "\n".join([
                    "Bounty Mode blocks the optional module layer because it can expand request volume and payload behavior.",
                    "Run without --enable-modules / features=modules, or use a normal authorized scan outside Bounty Mode."
                ]),
                title="Bounty Mode Guardrail",
                border_style="red"
            )
        )
        return 1
    scan_context_label = build_scan_context_label(
        auth_headers=auth_headers,
        auth_cookies=auth_cookies,
        auth_label=getattr(args, "auth_label", None)
    )
    if getattr(args, "auth_context_profiles", None) and all(
        (getattr(args, "auth_context_profiles", {}) or {}).get(context_name)
        for context_name in ("user_a", "user_b")
    ):
        scan_context_label = "Authenticated (User A vs User B)"

    selected_url_limit = (
        getattr(args, "max_urls", None)
        if getattr(args, "custom_url_limit", False)
        else None
    ) or MODE_URL_LIMITS.get(
        args.effective_mode,
        MODE_URL_LIMITS["balanced"]
    )

    log_info(
        f"[CLI] Crawl mode: {'disabled (--no-crawl)' if args.no_crawl else 'enabled (same-origin)'}"
    )
    log_info(
        f"[CLI] URL limit: {selected_url_limit}"
        f"{' (custom cap; maximum)' if getattr(args, 'custom_url_limit', False) else ' (mode default maximum)'}"
    )
    log_info(f"[CLI] Log output: {'verbose' if args.verbose else 'normal'}")
    log_info(f"[CLI] Feature groups: {format_group_list(selected_feature_groups)}")
    log_info(f"[CLI] Report formats: {','.join(report_formats) if report_formats else 'none'}")
    log_info(f"[CLI] Scan context: {scan_context_label}")
    if scan_context_label == "Authenticated (User A vs User B)":
        log_info("[AUTH] Multi-context mode enabled (user_a vs user_b)")
    if args.mode == "custom":
        log_info("[CLI] Mode: custom")
        log_info(f"[CLI] Behavior: {args.effective_mode}")
    if getattr(args, "engagement_preset", None):
        log_info(f"[CLI] Engagement preset: {args.engagement_preset}")
    if getattr(args, "delivery_bundle", False):
        log_info(f"[CLI] Delivery bundle: enabled -> {args.bundle_dir}")
        log_info(
            "[CLI] Handoff review state: "
            f"{getattr(args, 'review_state', None) or 'internal_review'}"
        )
    if getattr(args, "real_target_safe", False):
        log_info(
            "[SAFE_MODE] Real-target-safe guardrails active | "
            "target=narrow-endpoint | mode=quick | crawl=disabled | "
            "url_limit=1 | validation_filtering=active"
        )
    if getattr(args, "bounty_mode", False):
        log_info(
            "[BOUNTY] Bounty Mode active | "
            "target=exact-endpoint | crawl=disabled | max_urls=1 | "
            f"rps_cap={getattr(args, 'bounty_max_rps', BOUNTY_SAFE_MAX_RPS)} | "
            f"researcher_header={'configured' if bounty_headers else 'not_configured'} | "
            f"scope_rules={len(getattr(args, 'bounty_scope', None) or [])}"
        )


    # -----------------------------
    # CORE SCAN
    # -----------------------------
    license_gate_result = enforce_license_before_scan()
    print("===== BEFORE LICENSE GATE =====")

    license_gate_result = enforce_license_before_scan()

    print("===== AFTER LICENSE GATE =====")
    print(license_gate_result)

    if not license_gate_result.allowed:
        log_info(f"[License] {license_gate_result.message}")
        RESULTS_CONSOLE.print(
            Panel(
                license_gate_result.message,
                title="License Required",
                border_style="red"
            )
        )
        return 1

    license_context = license_gate_result.context
    if license_gate_result.bypass:
        log_info("[License] Local development bypass enabled.")
        RESULTS_CONSOLE.print(
            Panel(
                license_gate_result.message,
                title="Local Development License Bypass",
                border_style="yellow"
            )
        )
    else:
        log_info(f"[License] {license_gate_result.message}")

    scan_id, results, workflow_context = run_scan(
        target=args.url,
        profile=None,
        mode=args.mode,
        effective_mode=args.effective_mode,
        no_crawl=args.no_crawl,
        feature_groups=selected_feature_groups,
        max_urls_override=getattr(args, "max_urls", None),
        auth_headers=auth_headers,
        auth_cookies=auth_cookies,
        extra_headers=bounty_headers,
        scan_context_label=scan_context_label,
        auth_context_profiles=getattr(args, "auth_context_profiles", None),
        controlled_execution=getattr(args, "real_target_safe", False),
        bounty_mode=getattr(args, "bounty_mode", False),
        bounty_context=_bounty_report_context(args),
        custom_url_limit=getattr(args, "custom_url_limit", False),
        request_rate_limit=getattr(args, "bounty_max_rps", None) if getattr(args, "bounty_mode", False) else None,
        custom_profile=getattr(args, "custom_profile", None)
    )
    findings_list, parent_dict, parent_key = _extract_findings_container(results)

    # === FINAL AUTH PROMOTION (EXECUTION GUARANTEED PATH) ===
    try:
        findings_list, promoted_auth_count = _promote_strong_auth_findings(findings_list)

        log_info(f"[DEBUG] Auth promotions applied (final): {promoted_auth_count}")

        # propagate back to results container (CRITICAL)
        if parent_dict is not None and parent_key is not None:
            parent_dict[parent_key] = findings_list

    except Exception as e:
        log_error(f"[DEBUG] Auth promotion failed: {e}")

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
            apply_auth_context(
                engine,
                args.url,
                auth_headers=auth_headers,
                auth_cookies=auth_cookies
            )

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
                    extra_findings = runner.run_modules(args.url, mode=args.effective_mode) or []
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

    findings_list, promoted_auth_count = _promote_strong_auth_findings(findings_list)
    log_info(f"[DEBUG] Auth promotions applied (final): {promoted_auth_count}")

    findings_list, suppressed_validation_count = _filter_reportable_findings(findings_list)
    if suppressed_validation_count:
        log_info(
            f"[VALIDATION] Suppressed non-reportable auth/noise findings: {suppressed_validation_count}"
        )

    delivery_validated_count = 0
    delivery_auth_validated_count = 0
    for finding in list(findings_list or []):
        if isinstance(finding, dict):
            evidence = finding.get("evidence") or {}
            evidence = evidence if isinstance(evidence, dict) else {}
            vuln_type = str(finding.get("vuln_type") or finding.get("type") or "").lower()
            validation_status = str(
                finding.get("validation_status")
                or evidence.get("validation_status")
                or ""
            ).lower()
        else:
            raw_evidence = getattr(finding, "evidence", None)
            evidence = raw_evidence if isinstance(raw_evidence, dict) else {}
            vuln_type = str(
                getattr(finding, "vuln_type", None)
                or getattr(finding, "type", None)
                or ""
            ).lower()
            validation_status = str(
                getattr(finding, "validation_status", None)
                or evidence.get("validation_status")
                or ""
            ).lower()

        if validation_status == "validated":
            delivery_validated_count += 1
            if vuln_type in (
                "auth_diff",
                "idor",
                "broken_access_control",
                "confirmed_bola_candidate",
                "possible_idor",
            ):
                delivery_auth_validated_count += 1

    log_info(
        "[Delivery] Client-ready summary: "
        f"reportable={len(findings_list)} "
        f"validated={delivery_validated_count} "
        f"validated_auth={delivery_auth_validated_count} "
        f"suppressed={suppressed_validation_count}"
    )

    if parent_dict is not None and parent_key is not None:
        parent_dict[parent_key] = findings_list

    # -----------------------------
    # OPTIONAL REPORT OUTPUT
    # -----------------------------
    if report_formats is not None:
        try:
            log_info(f"[Report] Starting generation (findings_count={len(findings_list)})")
            from core.reporting.report_writer import write_json_report, write_html_report

            report_paths = {}
            execution_context = _scan_execution_context(args, license_context)
            crawl_execution_context = _crawl_execution_context(workflow_context)
            if crawl_execution_context:
                execution_context = dict(execution_context or {})
                execution_context.update(crawl_execution_context)
            auth_preflight_execution_context = _auth_preflight_execution_context(workflow_context)
            if auth_preflight_execution_context:
                execution_context = dict(execution_context or {})
                execution_context.update(auth_preflight_execution_context)
            if "json" in report_formats:
                json_path = write_json_report(
                    out_dir=args.out_dir,
                    scan_id=scan_id,
                    target=args.url,
                    mode=args.mode,
                    findings=findings_list,
                    execution_context=execution_context
                )
                report_paths["json"] = json_path
                log_info(f"[Report] JSON saved: {json_path}")

            if "html" in report_formats:
                html_path = write_html_report(
                    out_dir=args.out_dir,
                    scan_id=scan_id,
                    target=args.url,
                    mode=args.mode,
                    findings=findings_list,
                    execution_context=execution_context
                )
                report_paths["html"] = html_path
                log_info(f"[Report] HTML saved: {html_path}")

            if getattr(args, "delivery_bundle", False):
                from core.reporting.delivery_bundle import create_delivery_bundle

                bundle_info = create_delivery_bundle(
                    bundle_dir=args.bundle_dir,
                    scan_id=scan_id,
                    target=args.url,
                    mode=args.mode,
                    report_paths=report_paths,
                    preset=getattr(args, "engagement_preset", None),
                    safe_mode=getattr(args, "real_target_safe", False),
                    crawl_enabled=not getattr(args, "no_crawl", False),
                    suppressed_count=suppressed_validation_count,
                    engagement_manifest=engagement_manifest,
                    review_state=getattr(args, "review_state", None),
                    pricing_tier=getattr(args, "pricing_tier", None),
                    service_tags=getattr(args, "service_tags", None),
                    export_zip=getattr(args, "export_zip", False),
                    execution_context=execution_context,
                )
                log_info(
                    "[Delivery] Bundle ready: "
                    f"{bundle_info.get('bundle_path')} "
                    f"| delivery_ready={bundle_info.get('delivery_ready')} "
                    f"| review_state={bundle_info.get('review_state')} "
                    f"| validated={bundle_info.get('validated_findings')} "
                    f"| validated_auth={bundle_info.get('validated_auth_findings')}"
                )
                log_info(f"[Delivery] Primary artifact: {bundle_info.get('primary_report_path')}")
                if bundle_info.get("archive_path"):
                    log_info(f"[Delivery] Zip archive: {bundle_info.get('archive_path')}")
                try:
                    from core.product_registry import register_bundle

                    registry_entry, registry_path = register_bundle(
                        bundle_info.get("bundle_path"),
                        registry_path=getattr(args, "registry_path", None),
                    )
                    log_info(
                        "[Product] Run registered: "
                        f"{registry_entry.get('run_id')} -> {registry_path}"
                    )
                except Exception as registry_error:
                    log_info(
                        "[Product] Run registry update failed: "
                        f"{type(registry_error).__name__}: {registry_error!r}"
                    )

        except Exception as e:
            log_info(f"[Report] Failed to generate report: {type(e).__name__}: {e!r}")

    # -----------------------------
    # OPTIONAL OUTPUT
    # -----------------------------
    if args.print_findings:
        try:

            log_info(f"[Results] ScanID={scan_id} | Total findings: {len(findings_list)}")
            _render_terminal_findings(scan_id, findings_list)
            _render_level3_auth_findings(findings_list, workflow_context=workflow_context)
            leads_limited, limit_reason = _detect_lead_generation_limit(workflow_context=workflow_context)

            if leads_limited:
                log_info("[Leads] Skipped due to insufficient discovery")
                _render_limited_leads_message(limit_reason)
            else:
                _render_bug_bounty_leads(findings_list, workflow_context=workflow_context)
                _render_level2_bug_hunting_leads(findings_list, workflow_context=workflow_context)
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
