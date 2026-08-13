"""SentinelHunter license portal API client.

This client is intentionally separate from scanner request engines. It talks
only to the license portal and never logs raw license keys or device values.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from urllib.parse import urljoin

import requests


@dataclass(frozen=True)
class LicenseApiResult:
    ok: bool
    status: str = ""
    error: str = ""
    message: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    http_status: int = 0


def _canonical_payload(payload: Dict[str, Any]) -> str:
    signed = {key: value for key, value in payload.items() if key != "signature"}
    return json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_response_payload(payload: Dict[str, Any], secret: str) -> str:
    return hmac.new(
        str(secret).encode("utf-8"),
        _canonical_payload(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class LicenseApiClient:
    def __init__(
        self,
        base_url: str,
        response_secret: str = "",
        allow_unsigned_local: bool = False,
        timeout: float = 8.0,
        session: Optional[Any] = None,
    ) -> None:
        self.base_url = str(base_url or "").rstrip("/") + "/"
        self.response_secret = str(response_secret or "")
        self.allow_unsigned_local = bool(allow_unsigned_local)
        self.timeout = float(timeout)
        self.session = session or requests.Session()

    def activate(
        self,
        *,
        license_key: str,
        device_fingerprint: str,
        device_label: str = "",
        client_version: str = "",
    ) -> LicenseApiResult:
        payload = {
            "license_key": license_key,
            "device_fingerprint": device_fingerprint,
        }
        if device_label:
            payload["device_label"] = device_label
        if client_version:
            payload["client_version"] = client_version


        return self._post("api/license/activate.php", payload)

    def verify(
        self,
        *,
        license_key: str,
        device_fingerprint: str,
        client_version: str = "",
    ) -> LicenseApiResult:
        payload = {
            "license_key": license_key,
            "device_fingerprint": device_fingerprint,
        }
        if client_version:
            payload["client_version"] = client_version
        return self._post("api/license/verify.php", payload)

    def deactivate(self, *, license_key: str, device_fingerprint: str) -> LicenseApiResult:
        return self._post(
            "api/license/deactivate.php",
            {
                "license_key": license_key,
                "device_fingerprint": device_fingerprint,
            },
        )

    def _post(self, endpoint: str, payload: Dict[str, Any]) -> LicenseApiResult:
        if not self.base_url.strip("/"):
            return LicenseApiResult(
                False,
                error="missing_api_base_url",
                message="License API is not configured.",
            )

        url = urljoin(self.base_url, endpoint)

        try:
            response = requests.post(
                url,
                json=payload,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "User-Agent": "SentinelHunter/0.9.1",
                    "Connection": "close",
                },
                timeout=self.timeout,
                verify=True,
            )



        except requests.RequestException as e:


            return LicenseApiResult(
                False,
                error="api_unavailable",
                message=str(e),
            )

        try:
            data = response.json()

        except ValueError:
            return LicenseApiResult(
                False,
                error="invalid_api_response",
                message="License API returned an invalid response.",
                http_status=getattr(response, "status_code", 0) or 0,
            )

        if not isinstance(data, dict):
            return LicenseApiResult(
                False,
                error="invalid_api_response",
                message="License API returned an invalid response.",
                http_status=getattr(response, "status_code", 0) or 0,
            )

        signature_result = self._verify_signature(data)
        if signature_result is not None:
            return signature_result


        ok = bool(data.get("ok"))

        return LicenseApiResult(
            ok=ok,
            status=str(data.get("status") or ""),
            error=str(data.get("error") or ""),
            message=str(data.get("message") or ""),
            payload=data,
            http_status=response.status_code,
        )

    def _verify_signature(self, payload: Dict[str, Any]) -> Optional[LicenseApiResult]:
        signature = str(payload.get("signature") or "")

        if not self.response_secret:
            if self.allow_unsigned_local:
                return None
            return LicenseApiResult(
                False,
                error="missing_response_secret",
                message="License response verification is not configured.",
                payload={key: value for key, value in payload.items() if key != "signature"},
            )

        if not signature:
            return LicenseApiResult(
                False,
                error="missing_signature",
                message="License API response signature is missing.",
            )

        expected = sign_response_payload(payload, self.response_secret)
        if not hmac.compare_digest(signature.lower(), expected.lower()):
            return LicenseApiResult(
                False,
                error="invalid_signature",
                message="License API response signature is invalid.",
            )

        return None
