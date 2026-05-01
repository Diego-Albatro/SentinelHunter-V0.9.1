"""Release-time license configuration guardrails.

This script is intentionally dependency-free so it can run before packaging.
Production mode fails closed when license portal settings look local, missing,
or unsafe for a distributable SentinelHunter build.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlparse


API_BASE_URL_ENV = "SENTINELHUNTER_LICENSE_API_BASE_URL"
RESPONSE_SECRET_ENV = "SENTINELHUNTER_LICENSE_RESPONSE_SECRET"
LICENSE_KEY_ENV = "SENTINELHUNTER_LICENSE_KEY"
BYPASS_ENV = "SENTINELHUNTER_LICENSE_BYPASS"
ALLOW_UNSIGNED_ENV = "SENTINELHUNTER_LICENSE_ALLOW_UNSIGNED_LOCAL"

MODES = {"production", "local"}
LOCAL_HOSTNAMES = {"localhost", "0.0.0.0", "::1"}
PLACEHOLDER_SECRETS = {
    "change_me",
    "changeme",
    "change-me",
    "replace_me",
    "replace-me",
    "placeholder",
    "default",
    "secret",
    "response-secret",
    "license-response-secret",
    "sentinelhunter-license-response-secret",
    "test",
    "test-secret",
}


@dataclass(frozen=True)
class CheckResult:
    ok: bool
    messages: List[str]


def _has_value(env: Dict[str, str], name: str) -> bool:
    return bool(str(env.get(name, "") or "").strip())


def _normalized_secret(value: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "", str(value or "").strip().lower())


def _secret_looks_unsafe(value: str) -> bool:
    normalized = _normalized_secret(value)
    if len(str(value or "")) < 32:
        return True
    if normalized in PLACEHOLDER_SECRETS:
        return True
    if normalized.startswith(("change_me", "changeme", "replace_me", "placeholder")):
        return True
    if "your_secret" in normalized or "your-response-secret" in normalized:
        return True
    return False


def _host_is_local(hostname: str) -> bool:
    host = str(hostname or "").strip().lower().strip("[]")
    if not host:
        return True
    if host in LOCAL_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        parsed_ip = ip_address(host)
    except ValueError:
        return False
    return parsed_ip.is_loopback or parsed_ip.is_private or parsed_ip.is_link_local or parsed_ip.is_unspecified


def _url_is_local_or_test(url: str) -> bool:
    parsed = urlparse(str(url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return True
    return _host_is_local(parsed.hostname or "")


def check_environment(env: Optional[Dict[str, str]] = None, mode: str = "production") -> CheckResult:
    env = dict(env if env is not None else os.environ)
    selected_mode = str(mode or "production").strip().lower()
    if selected_mode not in MODES:
        return CheckResult(False, [f"FAIL: unsupported mode '{mode}'. Use production or local."])

    failures: List[str] = []
    warnings: List[str] = []

    if _has_value(env, LICENSE_KEY_ENV):
        failures.append(f"FAIL: {LICENSE_KEY_ENV} must not be set while building release artifacts.")

    bypass = str(env.get(BYPASS_ENV, "") or "").strip()
    allow_unsigned = str(env.get(ALLOW_UNSIGNED_ENV, "") or "").strip()
    api_url = str(env.get(API_BASE_URL_ENV, "") or "").strip()
    response_secret = str(env.get(RESPONSE_SECRET_ENV, "") or "")

    if selected_mode == "production":
        if bypass == "local-dev":
            failures.append(f"FAIL: {BYPASS_ENV}=local-dev is not allowed for production packaging.")
        if allow_unsigned == "1":
            failures.append(f"FAIL: {ALLOW_UNSIGNED_ENV}=1 is not allowed for production packaging.")
        if not api_url:
            failures.append(f"FAIL: {API_BASE_URL_ENV} is required for production packaging.")
        else:
            parsed = urlparse(api_url)
            if parsed.scheme.lower() != "https":
                failures.append(f"FAIL: {API_BASE_URL_ENV} must use HTTPS for production packaging.")
            if _url_is_local_or_test(api_url):
                failures.append(f"FAIL: {API_BASE_URL_ENV} must not point to localhost or a private/local address.")
        if not response_secret:
            failures.append(f"FAIL: {RESPONSE_SECRET_ENV} is required for production packaging.")
        elif _secret_looks_unsafe(response_secret):
            failures.append(f"FAIL: {RESPONSE_SECRET_ENV} looks like a placeholder or weak test value.")
    else:
        if not api_url:
            warnings.append(f"WARN: {API_BASE_URL_ENV} is not set; local checks will rely on runtime configuration.")
        elif _url_is_local_or_test(api_url):
            warnings.append(f"WARN: local mode explicitly allows local license API URL for development builds.")
        if bypass == "local-dev":
            warnings.append(f"WARN: local-dev bypass is present; do not use this environment for production packaging.")
        if allow_unsigned == "1":
            warnings.append(f"WARN: unsigned local license responses are enabled for local development only.")
        if not response_secret:
            warnings.append(f"WARN: {RESPONSE_SECRET_ENV} is not set; production builds must provide it.")

    messages = [*failures, *warnings]
    if not failures:
        messages.append(f"PASS: license release configuration check passed in {selected_mode} mode.")
    return CheckResult(not failures, messages)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check SentinelHunter release license configuration.")
    parser.add_argument(
        "--mode",
        choices=sorted(MODES),
        default="production",
        help="Check mode. Production is strict and is the default.",
    )
    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    result = check_environment(mode=args.mode)
    for message in result.messages:
        print(message)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
