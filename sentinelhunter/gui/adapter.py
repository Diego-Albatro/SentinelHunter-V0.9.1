"""Thin desktop adapter over the existing SentinelHunter CLI.

The GUI intentionally uses this adapter instead of duplicating scan, licensing,
reporting, bundle, registry, or workspace behavior. Keeping command generation
centralized also makes the desktop app easier to package alongside the CLI EXE.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional


WORKFLOW_DEFAULTS = {
    "quick-endpoint": {
        "label": "Quick Endpoint Validation",
        "mode": "quick",
        "max_urls": 1,
        "no_crawl": True,
        "real_target_safe": True,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
        "engagement_preset": "api-endpoint-review",
        "features": "core,misconfig",
    },
    "standard": {
        "label": "Standard Security Scan",
        "mode": "balanced",
        "max_urls": 20,
        "no_crawl": False,
        "real_target_safe": False,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": False,
        "features": "default",
    },
    "client-delivery": {
        "label": "Client Delivery Engagement",
        "mode": "quick",
        "max_urls": 1,
        "no_crawl": True,
        "real_target_safe": True,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
        "engagement_preset": "client-delivery",
        "product_profile": "client-handoff",
        "review_state": "internal_review",
        "features": "default",
    },
    "bola-idor": {
        "label": "BOLA / IDOR Audit",
        "mode": "balanced",
        "max_urls": 8,
        "no_crawl": False,
        "real_target_safe": False,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
        "engagement_preset": "auth-validation",
        "review_state": "internal_review",
        "features": "default",
        "service_tags": "bola,idor,auth-diff",
    },
    "manifest": {
        "label": "Manifest-Based Engagement",
        "mode": "quick",
        "max_urls": 1,
        "no_crawl": True,
        "real_target_safe": True,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
        "review_state": "internal_review",
        "features": "default",
    },
    "advanced": {
        "label": "Advanced Custom Scan",
        "mode": "balanced",
        "max_urls": 20,
        "no_crawl": False,
        "real_target_safe": False,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": False,
        "features": "default",
    },
    "bounty": {
        "label": "Bounty / VDP Endpoint Validation",
        "mode": "quick",
        "max_urls": 1,
        "no_crawl": True,
        "real_target_safe": True,
        "bounty_mode": True,
        "bounty_max_rps": 3.0,
        "report": True,
        "report_formats": "json,html",
        "delivery_bundle": True,
        "engagement_preset": "bounty-safe",
        "review_state": "internal_review",
        "features": "core,auth,misconfig",
    },
}


@dataclass
class CommandResult:
    args: List[str]
    returncode: int
    stdout: str
    stderr: str


@dataclass
class ScanOptions:
    target: str = ""
    workflow: str = "quick-endpoint"
    config: str = ""
    engagement_manifest: str = ""
    engagement_preset: str = ""
    product_profile: str = ""
    profiles_file: str = "configs/product_profiles.json"
    mode: str = "quick"
    max_urls: Optional[int] = 1
    no_crawl: bool = True
    real_target_safe: bool = True
    bounty_mode: bool = False
    bounty_header: str = ""
    bounty_scope: str = ""
    bounty_max_rps: Optional[float] = None
    features: str = "default"
    report: bool = True
    report_formats: str = "json,html"
    out_dir: str = "reports"
    delivery_bundle: bool = False
    bundle_dir: str = "delivery_bundles"
    registry_path: str = ".sentinelhunter/run_registry.json"
    review_state: str = ""
    pricing_tier: str = ""
    service_tags: str = ""
    export_zip: bool = False
    auth_header: str = ""
    auth_cookie: str = ""
    user_a_cookie: str = ""
    user_b_cookie: str = ""
    auth_label: str = ""
    print_findings: bool = False
    verbose: bool = False

    @classmethod
    def for_workflow(cls, workflow: str) -> "ScanOptions":
        defaults = dict(WORKFLOW_DEFAULTS.get(workflow) or WORKFLOW_DEFAULTS["quick-endpoint"])
        defaults.pop("label", None)
        return cls(workflow=workflow, **defaults)


@dataclass
class LicenseIssueOptions:
    command: str
    name: str = ""
    tier: str = "pro"
    duration: str = ""
    output: str = ""
    plain: bool = False


@dataclass(frozen=True)
class LicenseCliIssue:
    code: str
    title: str
    message: str
    severity: str = "error"


class SentinelCliAdapter:
    """Build and run commands against the existing SentinelHunter CLI."""

    def __init__(self, cli_command: Optional[Iterable[str]] = None, cwd: Optional[str] = None):
        self.cwd = str(Path(cwd or os.getcwd()))
        self.cli_command = list(cli_command) if cli_command else self._default_cli_command()

    def _default_cli_command(self) -> List[str]:
        explicit = os.environ.get("SENTINELHUNTER_CLI")
        if explicit:
            return [explicit]

        if getattr(sys, "frozen", False):
            sibling_cli = Path(sys.executable).with_name("sentinelhunter.exe")
            if sibling_cli.exists() and sibling_cli != Path(sys.executable):
                return [str(sibling_cli)]
            return [sys.executable, "--cli-backend"]

        return [sys.executable, "-m", "sentinelhunter"]

    def command_line(self, args: Iterable[str]) -> List[str]:
        return [*self.cli_command, *[str(part) for part in args if part not in (None, "")]]

    def build_scan_command(self, options: ScanOptions) -> List[str]:
        args = ["scan"]

        if options.config:
            args += ["--config", options.config]
        if options.engagement_preset:
            args += ["--engagement-preset", options.engagement_preset]
        if options.product_profile:
            args += ["--product-profile", options.product_profile]
        if options.profiles_file:
            args += ["--profiles-file", options.profiles_file]
        if options.target:
            args += ["--url", options.target]
        if options.mode:
            args += ["--mode", options.mode]
        if options.no_crawl:
            args.append("--no-crawl")
        else:
            args.append("--crawl")
        if options.max_urls is not None:
            args += ["--max-urls", str(options.max_urls)]
        if options.real_target_safe:
            args.append("--real-target-safe")
        if options.bounty_mode:
            args.append("--bounty-mode")
        if options.bounty_header:
            args += ["--bounty-header", options.bounty_header]
        if options.bounty_scope:
            for scope in _split_csv(options.bounty_scope):
                args += ["--bounty-scope", scope]
        if options.bounty_max_rps is not None:
            args += ["--bounty-max-rps", str(options.bounty_max_rps)]
        if options.features:
            args += ["--features", options.features]
        if options.report:
            args.append("--report")
        if options.report_formats:
            args += ["--report-formats", options.report_formats]
        if options.out_dir:
            args += ["--out-dir", options.out_dir]
        if options.delivery_bundle:
            args.append("--delivery-bundle")
        if options.bundle_dir:
            args += ["--bundle-dir", options.bundle_dir]
        if options.registry_path:
            args += ["--registry-path", options.registry_path]
        if options.engagement_manifest:
            args += ["--engagement-manifest", options.engagement_manifest]
        if options.review_state:
            args += ["--review-state", options.review_state]
        if options.pricing_tier:
            args += ["--pricing-tier", options.pricing_tier]
        if options.service_tags:
            args += ["--service-tags", options.service_tags]
        if options.export_zip:
            args.append("--export-zip")
        if options.auth_header:
            args += ["--auth-header", options.auth_header]
        if options.auth_cookie:
            args += ["--auth-cookie", options.auth_cookie]
        if options.user_a_cookie:
            args += ["--user-a-cookie", options.user_a_cookie]
        if options.user_b_cookie:
            args += ["--user-b-cookie", options.user_b_cookie]
        if options.auth_label:
            args += ["--auth-label", options.auth_label]
        if options.print_findings:
            args.append("--print-findings")
        if options.verbose:
            args.append("--verbose")

        return self.command_line(args)

    def build_license_status_command(self) -> List[str]:
        return self.command_line(["license", "status"])

    def build_license_activate_command(self, key: str) -> List[str]:
        return self.command_line(["license", "activate", key])

    def build_license_issue_command(self, options: LicenseIssueOptions) -> List[str]:
        command = options.command.strip()
        args = ["license", command]
        if command == "issue-tester":
            if options.name:
                args += ["--tester", options.name]
        elif command == "issue-dev":
            if options.name:
                args += ["--customer", options.name]
            if options.tier:
                args += ["--tier", options.tier]
        elif command == "issue-paid":
            if options.name:
                args += ["--customer", options.name]
            if options.tier:
                args += ["--tier", options.tier]
        else:
            raise ValueError(f"Unsupported license issue command: {command}")

        if options.duration:
            args += ["--duration", options.duration]
        if options.output:
            args += ["--output", options.output]
        if options.plain:
            args.append("--plain")
        return self.command_line(args)

    def build_bundle_inspect_command(self, bundle_path: str) -> List[str]:
        return self.command_line(["bundle", "inspect", bundle_path])

    def build_runs_list_command(
        self,
        registry_path: str = ".sentinelhunter/run_registry.json",
        review_state: str = "",
        preset: str = "",
        target: str = "",
        delivery_ready: str = "",
        include_archived: bool = False,
    ) -> List[str]:
        args = ["runs", "list", "--registry-path", registry_path]
        if review_state:
            args += ["--review-state", review_state]
        if preset:
            args += ["--preset", preset]
        if target:
            args += ["--target", target]
        if delivery_ready:
            args += ["--delivery-ready", delivery_ready]
        if include_archived:
            args.append("--include-archived")
        return self.command_line(args)

    def build_runs_detail_command(self, run_id: str, registry_path: str = ".sentinelhunter/run_registry.json") -> List[str]:
        return self.command_line(["runs", "detail", run_id, "--registry-path", registry_path])

    def build_runs_profiles_command(self, profiles_file: str = "configs/product_profiles.json") -> List[str]:
        return self.command_line(["runs", "profiles", "--profiles-file", profiles_file])

    def build_workspace_export_command(
        self,
        archive: str,
        registry_path: str = ".sentinelhunter/run_registry.json",
        filters: Optional[dict] = None,
    ) -> List[str]:
        filters = filters or {}
        args = ["workspace", "export", archive, "--registry-path", registry_path]
        for run_id in filters.get("run_ids") or []:
            args += ["--run-id", run_id]
        for key in ("review_state", "preset", "target", "delivery_ready"):
            value = filters.get(key)
            if value:
                args += [f"--{key.replace('_', '-')}", str(value)]
        if filters.get("include_archived"):
            args.append("--include-archived")
        return self.command_line(args)

    def build_workspace_import_command(
        self,
        archive: str,
        destination_dir: str = "imported_workspaces",
        registry_path: str = ".sentinelhunter/run_registry.json",
    ) -> List[str]:
        return self.command_line([
            "workspace",
            "import",
            archive,
            "--destination-dir",
            destination_dir,
            "--registry-path",
            registry_path,
        ])

    def build_workspace_inspect_command(self, archive: str) -> List[str]:
        return self.command_line(["workspace", "inspect", archive])

    def run(self, command: List[str], timeout: Optional[int] = None) -> CommandResult:
        completed = subprocess.run(
            command,
            cwd=self.cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return CommandResult(command, completed.returncode, completed.stdout, completed.stderr)

    def stream(self, command: List[str]) -> Iterator[str]:
        process = subprocess.Popen(
            command,
            cwd=self.cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

        try:
            assert process.stdout is not None
            for line in process.stdout:
                yield line.rstrip("\n")
        finally:
            if process.stdout:
                process.stdout.close()

        process.wait()
        yield f"[process exited with code {process.returncode}]"

    def latest_reports(self, out_dir: str = "reports") -> dict:
        root = Path(self.cwd) / out_dir
        reports = {"json": None, "html": None}
        if not root.exists():
            return reports

        for suffix, key in (("*.json", "json"), ("*.html", "html")):
            matches = sorted(root.glob(suffix), key=lambda path: path.stat().st_mtime, reverse=True)
            reports[key] = str(matches[0]) if matches else None
        return reports


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


SECRET_COMMAND_FLAGS = {
    "--auth-cookie",
    "--auth-header",
    "--user-a-cookie",
    "--user-b-cookie",
    "--license-key",
    "--license",
    "--license-response-secret",
    "--response-secret",
    "--api-secret",
}
LICENSE_ENV_NAMES = {
    "SENTINELHUNTER_LICENSE_KEY",
    "SENTINELHUNTER_LICENSE_RESPONSE_SECRET",
    "SENTINELHUNTER_API_SECRET",
}
LICENSE_KEY_PATTERNS = (
    re.compile(r"\bSH-[A-Z0-9]{3,}(?:-[A-Z0-9]{3,}){2,}\b", re.IGNORECASE),
    re.compile(r"\bSHLK1\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,}\b"),
)


def redact_sensitive_text(text: str, env: Optional[Dict[str, str]] = None) -> str:
    rendered = str(text or "")
    env_values = env if env is not None else os.environ

    for name in LICENSE_ENV_NAMES:
        value = str(env_values.get(name, "") or "")
        if value and len(value) >= 6:
            rendered = rendered.replace(value, "<REDACTED>")
        rendered = re.sub(
            rf"({re.escape(name)}\s*=\s*)([^\s;]+)",
            rf"\1<REDACTED>",
            rendered,
            flags=re.IGNORECASE,
        )
        rendered = re.sub(
            rf"(\$env:{re.escape(name)}\s*=\s*)(['\"]?)([^'\"\r\n]+)(\2)",
            rf"\1\2<REDACTED>\4",
            rendered,
            flags=re.IGNORECASE,
        )

    for pattern in LICENSE_KEY_PATTERNS:
        rendered = pattern.sub("<REDACTED>", rendered)
    return rendered


def classify_license_cli_output(text: str) -> Optional[LicenseCliIssue]:
    lower = str(text or "").lower()
    if not lower:
        return None

    if "local development license bypass" in lower or "local-dev-bypass" in lower:
        return LicenseCliIssue(
            "local_dev_bypass",
            "Local Development License Bypass",
            "Local development bypass is active. Do not use this for production scans.",
            "warning",
        )
    if "response signature is invalid" in lower or "invalid_signature" in lower or "tampered" in lower:
        return LicenseCliIssue(
            "invalid_signature",
            "License Response Verification Failed",
            "The license service response could not be verified. Scan blocked before execution.",
        )
    if "license service is unavailable" in lower or "api_unavailable" in lower or "network unavailable" in lower:
        return LicenseCliIssue(
            "api_unavailable",
            "License Service Unavailable",
            "The license service is unavailable. Check the portal URL, network, and response secret.",
        )
    if "device limit" in lower or "device_limit_reached" in lower:
        return LicenseCliIssue(
            "device_limit_reached",
            "License Device Limit Reached",
            "This license has reached its device limit. Ask an admin to reset or increase device access.",
        )
    if "device activation was reset" in lower or "device_reset" in lower or "device was reset" in lower:
        return LicenseCliIssue(
            "device_reset",
            "Device Activation Reset",
            "This device activation was reset. Reactivate or contact an administrator.",
        )
    if "device is not activated" in lower or "device_not_activated" in lower or "device deactivated" in lower:
        return LicenseCliIssue(
            "device_not_activated",
            "Device Not Activated",
            "This device is not active for the license. Activate it or contact an administrator.",
        )
    if "revoked" in lower:
        return LicenseCliIssue(
            "revoked",
            "License Revoked",
            "This license has been revoked. Scan blocked before execution.",
        )
    if "expired" in lower:
        return LicenseCliIssue(
            "expired",
            "License Expired",
            "This license is expired. Renew the license before scanning.",
        )
    if "inactive" in lower:
        return LicenseCliIssue(
            "inactive",
            "License Inactive",
            "This license is inactive. Contact an administrator before scanning.",
        )
    if "invalid license" in lower or "invalid_license" in lower or "could not be validated" in lower:
        return LicenseCliIssue(
            "invalid_license",
            "Invalid License",
            "The license could not be validated. Check the key and portal configuration.",
        )
    if "license key is required" in lower or "missing_license_key" in lower or "license required" in lower:
        return LicenseCliIssue(
            "missing_license_key",
            "License Required",
            "A SentinelHunter license key is required before scanning.",
        )
    return None


def gui_command_completion_message(label: str, code: int, issue: Optional[LicenseCliIssue] = None) -> str:
    if issue is not None and code != 0:
        if str(label or "").strip().lower() == "scan":
            return f"Scan blocked by license: {issue.message}"
        return f"{label} license check failed: {issue.message}"
    return f"{label} finished with exit code {code}"


def redact_command_for_display(command: Iterable[str]) -> str:
    redacted = []
    redact_next = False
    parts = [str(part) for part in command]
    for index, part in enumerate(parts):
        text = str(part)
        if redact_next:
            redacted.append("<REDACTED>")
            redact_next = False
            continue
        if index >= 2 and parts[index - 2:index] == ["license", "activate"]:
            redacted.append("<REDACTED>")
            continue
        if text in SECRET_COMMAND_FLAGS:
            redacted.append(text)
            redact_next = True
            continue
        replaced = False
        for flag in SECRET_COMMAND_FLAGS:
            prefix = f"{flag}="
            if text.startswith(prefix):
                redacted.append(f"{flag}=<REDACTED>")
                replaced = True
                break
        if not replaced:
            redacted.append(redact_sensitive_text(text))
    return redact_sensitive_text(subprocess.list2cmdline(redacted))
