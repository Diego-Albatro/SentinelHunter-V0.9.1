#!/usr/bin/env python3
"""Local-only manual checks for the 401/403/404 access-bypass validator.

This helper is intentionally limited to harmless GET requests against a local
OWASP Juice Shop Docker lab. It does not brute force paths, mutate state, or
exercise checkout/payment/refund/coupon/account-abuse workflows.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.access_bypass_validator import (
    CONFIRMED_ACCESS_BYPASS,
    validate_access_bypass_candidate,
)


DEFAULT_BASE_URL = "http://localhost:3000"
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "host.docker.internal"}
REQUEST_TIMEOUT_SECONDS = 3
HARMLESS_GET_PATHS = (
    "/",
    "/rest/user/whoami",
    "/rest/admin/application-configuration",
    "/api/Users/999999",
    "/this-path-should-not-exist-sentinelhunter",
)


@dataclass(frozen=True)
class LocalResponse:
    url: str
    status_code: int
    body: str

    def as_validator_response(self) -> dict:
        return {
            "status_code": self.status_code,
            "body": self.body,
            "length": len(self.body.encode("utf-8", errors="replace")),
        }


@dataclass(frozen=True)
class ValidationCase:
    name: str
    url: str
    baseline: dict
    candidate: dict
    protected_markers: list[str] | None = None
    ownership_markers: list[str] | None = None


def _fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def _validated_base_url() -> str:
    base_url = os.environ.get("JUICE_SHOP_URL", DEFAULT_BASE_URL).strip()
    parsed = urlparse(base_url)

    if parsed.scheme not in {"http", "https"}:
        _fail("JUICE_SHOP_URL must use http or https.")

    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        _fail(
            "Refusing to run outside a local lab. "
            f"Host must be one of {sorted(ALLOWED_HOSTS)}, got {host!r}."
        )

    return base_url.rstrip("/") + "/"


def _fetch_get(base_url: str, path: str) -> LocalResponse:
    url = urljoin(base_url, path.lstrip("/"))
    request = Request(url, method="GET", headers={"User-Agent": "SentinelHunter-local-manual-check"})
    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            raw = response.read(20000)
            status_code = int(response.status)
    except HTTPError as exc:
        raw = exc.read(20000)
        status_code = int(exc.code)
    except URLError as exc:
        _fail(f"GET {url} failed. Is the local Juice Shop lab running? {exc}")

    body = raw.decode("utf-8", errors="replace")
    return LocalResponse(url=url, status_code=status_code, body=body)


def _is_client_reportable(result: dict) -> bool:
    return str(result.get("reportability") or "").lower() == "client_reportable"


def _print_result(case: ValidationCase, result: dict) -> None:
    print(f"[{case.name}]")
    print(f"url={case.url}")
    print(f"verdict={result.get('verdict')}")
    print(f"reason={result.get('reason')}")
    print(f"reportability={result.get('reportability')}")
    print(f"baseline_status={result.get('baseline_status')}")
    print(f"candidate_status={result.get('candidate_status')}")
    print()


def _live_status_only_cases(responses: list[LocalResponse]) -> list[ValidationCase]:
    cases: list[ValidationCase] = []
    missing = responses[-1]
    baseline = missing.as_validator_response()

    for response in responses[:-1]:
        cases.append(
            ValidationCase(
                name=f"live_status_only_{response.status_code}_vs_{missing.status_code}",
                url=response.url,
                baseline=baseline,
                candidate=response.as_validator_response(),
            )
        )

    return cases


def _synthetic_cases(base_url: str) -> list[ValidationCase]:
    return [
        ValidationCase(
            name="synthetic_status_only_guard",
            url=urljoin(base_url, "synthetic/status-only-candidate"),
            baseline={"status_code": 403, "body": "Forbidden", "length": 9},
            candidate={"status_code": 200, "body": "Large generic page with no protected proof.", "length": 4200},
        ),
        ValidationCase(
            name="synthetic_generic_login_page_guard",
            url=urljoin(base_url, "synthetic/login-candidate"),
            baseline={"status_code": 403, "body": "Forbidden", "length": 9},
            candidate={
                "status_code": 200,
                "body": "<html><title>Login</title>Please sign in to continue.</html>",
            },
        ),
        ValidationCase(
            name="synthetic_positive_control",
            url=urljoin(base_url, "synthetic/private-candidate"),
            baseline={"status_code": 403, "body": "Forbidden", "length": 9},
            candidate={
                "status_code": 200,
                "body": "PROTECTED_CONTENT_MARKER account_id=12345 user_private_data=true",
            },
            protected_markers=["PROTECTED_CONTENT_MARKER", "user_private_data"],
        ),
    ]


def _run_case(case: ValidationCase) -> dict:
    return validate_access_bypass_candidate(
        case.baseline,
        case.candidate,
        case.url,
        context={"source": "manual_juice_shop_access_bypass_check", "method": "GET"},
        protected_markers=case.protected_markers,
        ownership_markers=case.ownership_markers,
    )


def main() -> int:
    base_url = _validated_base_url()
    print(f"Using local Juice Shop base URL: {base_url}")

    responses = [_fetch_get(base_url, path) for path in HARMLESS_GET_PATHS]
    cases = _live_status_only_cases(responses) + _synthetic_cases(base_url)

    failed = False
    for case in cases:
        result = _run_case(case)
        _print_result(case, result)

        has_proof = bool(case.protected_markers or case.ownership_markers)
        baseline_status = int(result.get("baseline_status") or 0)
        candidate_status = int(result.get("candidate_status") or 0)

        if (
            baseline_status in {401, 403, 404}
            and baseline_status != candidate_status
            and not has_proof
            and _is_client_reportable(result)
        ):
            print("ERROR: status-code-only variation became client_reportable.", file=sys.stderr)
            failed = True

        if (
            case.name == "synthetic_generic_login_page_guard"
            and _is_client_reportable(result)
        ):
            print("ERROR: generic login page became client_reportable.", file=sys.stderr)
            failed = True

        if not has_proof and _is_client_reportable(result):
            print(
                "ERROR: candidate without protected/ownership indicators became client_reportable.",
                file=sys.stderr,
            )
            failed = True

        if case.name == "synthetic_positive_control":
            if (
                result.get("verdict") != CONFIRMED_ACCESS_BYPASS
                or result.get("reportability") != "client_reportable"
            ):
                print(
                    "ERROR: positive control did not produce confirmed_access_bypass/client_reportable.",
                    file=sys.stderr,
                )
                failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
