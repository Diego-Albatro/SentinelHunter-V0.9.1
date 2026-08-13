"""Pre-scan SentinelHunter license enforcement."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from core.device_fingerprint import get_device_fingerprint
from core.license_api_client import LicenseApiClient, LicenseApiResult
from core.license_cache import OfflineGraceResult, save_license_cache, validate_offline_grace
from core.license_manager import LicenseManager


LICENSE_KEY_ENV = "SENTINELHUNTER_LICENSE_KEY"
LICENSE_API_BASE_URL_ENV = "SENTINELHUNTER_LICENSE_API_BASE_URL"
LICENSE_RESPONSE_SECRET_ENV = "SENTINELHUNTER_LICENSE_RESPONSE_SECRET"
LICENSE_BYPASS_ENV = "SENTINELHUNTER_LICENSE_BYPASS"
ALLOW_UNSIGNED_LOCAL_ENV = "SENTINELHUNTER_LICENSE_ALLOW_UNSIGNED_LOCAL"
LOCAL_ENV_NAMES = ("SENTINELHUNTER_ENV", "APP_ENV", "ENV")
LOCAL_ENV_VALUES = {"local", "dev", "development", "test", "testing"}
LOCAL_DEFAULT_API_BASE_URL = "http://127.0.0.1:8000"
ACTIVATION_REQUIRED_ERRORS = {"device_not_activated", "activation_required", "not_activated"}
ALLOW_STATUSES = {"valid", "activated", "already_active"}
OFFLINE_GRACE_ERRORS = {"api_unavailable"}
_LICENSE_GATE_MARKER: Optional[Dict[str, Any]] = None
_SAFE_MARKER_FIELDS = {
    "activation_id",
    "bypass_local_dev",
    "device_status",
    "license_prefix",
    "license_status",
    "verified_at",
}


@dataclass(frozen=True)
class LicenseGateResult:
    allowed: bool
    reason: str
    message: str
    context: Dict[str, Any] = field(default_factory=dict)
    bypass: bool = False


class LicenseGateRequiredError(RuntimeError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sanitize_marker_context(context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    raw_context = dict(context or {})
    sanitized = {
        key: raw_context[key]
        for key in _SAFE_MARKER_FIELDS
        if key in raw_context and raw_context[key] not in (None, "")
    }
    sanitized.setdefault("verified_at", _utc_now())
    return sanitized


def mark_license_gate_verified(context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    global _LICENSE_GATE_MARKER
    _LICENSE_GATE_MARKER = _sanitize_marker_context(context)
    return dict(_LICENSE_GATE_MARKER)


def clear_license_gate_verified() -> None:
    global _LICENSE_GATE_MARKER
    _LICENSE_GATE_MARKER = None


def is_license_gate_verified() -> bool:
    return _LICENSE_GATE_MARKER is not None


def license_gate_verified_context() -> Dict[str, Any]:
    return dict(_LICENSE_GATE_MARKER or {})


def require_license_gate_verified() -> Dict[str, Any]:
    if _LICENSE_GATE_MARKER is None:
        raise LicenseGateRequiredError(
            "SentinelHunter license gate has not verified this process. Scan blocked before execution."
        )
    return dict(_LICENSE_GATE_MARKER)


def is_local_dev_environment(env: Optional[Dict[str, str]] = None) -> bool:
    env = env if env is not None else os.environ
    for name in LOCAL_ENV_NAMES:
        if str(env.get(name, "") or "").strip().lower() in LOCAL_ENV_VALUES:
            return True
    return "PYTEST_CURRENT_TEST" in env


def license_key_prefix(raw_key: str) -> str:
    normalized = re.sub(r"\s+", "", str(raw_key or "").upper())
    if not normalized:
        return ""
    parts = [part for part in normalized.split("-") if part]
    if len(parts) >= 2:
        return "-".join(parts[:2])
    return normalized[:8]


def _read_license_key(env: Dict[str, str]) -> str:
    from_env = str(env.get(LICENSE_KEY_ENV, "") or "").strip()
    if from_env:
        return from_env

    manager = LicenseManager(env=env)
    if hasattr(manager, "read_configured_license_key"):
        raw_key, _source = manager.read_configured_license_key()
        return str(raw_key or "").strip()
    raw_key, _source = manager._read_configured_key()
    return str(raw_key or "").strip() if raw_key else ""


def _api_base_url(env: Dict[str, str]) -> str:
    configured = str(env.get(LICENSE_API_BASE_URL_ENV, "") or "").strip()
    if configured:
        return configured
    if is_local_dev_environment(env):
        return LOCAL_DEFAULT_API_BASE_URL
    return ""


def _safe_failure_message(result: LicenseApiResult) -> str:
    code = str(result.error or result.status or "license_check_failed").lower()
    messages = {
        "api_unavailable": "License service is unavailable. Scan blocked before execution.",
        "device_limit_reached": "License device limit reached. Scan blocked before execution.",
        "device_not_activated": "This device is not activated. Scan blocked before execution.",
        "device_reset": "This device activation was reset. Scan blocked before execution.",
        "expired": "License is expired. Scan blocked before execution.",
        "inactive": "License is inactive. Scan blocked before execution.",
        "invalid": "License could not be validated. Scan blocked before execution.",
        "invalid_api_response": "License service returned an invalid response. Scan blocked before execution.",
        "invalid_license": "License could not be validated. Scan blocked before execution.",
        "invalid_signature": "License response signature is invalid. Scan blocked before execution.",
        "missing_response_secret": "License response verification is not configured. Scan blocked before execution.",
        "missing_signature": "License response signature is missing. Scan blocked before execution.",
        "revoked": "License has been revoked. Scan blocked before execution.",
    }
    return messages.get(code, "License check failed. Scan blocked before execution.")


def _context_from_payload(payload: Dict[str, Any], prefix: str) -> Dict[str, str]:
    status = str(payload.get("license_status") or payload.get("status") or "valid").lower()
    return {
        "license_mode": "licensed",
        "license_tier": "",
        "license_state": status,
        "license_id": f"{prefix}-****" if prefix else "",
        "expires_at": str(payload.get("expires_at") or ""),
        "module_access": "Full optional module set",
    }


def _is_allowed_response(result: LicenseApiResult) -> bool:
    if not result.ok:
        return False
    status = str(result.status or result.payload.get("status") or "").lower()
    license_status = str(result.payload.get("license_status") or "").lower()
    device_status = str(result.payload.get("device_status") or "").lower()
    if status not in ALLOW_STATUSES:
        return False
    if license_status and license_status != "active":
        return False
    if device_status and device_status != "active":
        return False
    return True


def _marker_context_from_payload(payload: Dict[str, Any], prefix: str) -> Dict[str, Any]:
    return {
        "activation_id": payload.get("activation_id"),
        "device_status": str(payload.get("device_status") or ""),
        "license_prefix": prefix,
        "license_status": str(payload.get("license_status") or payload.get("status") or ""),
    }


def _context_from_offline_grace(result: OfflineGraceResult) -> Dict[str, str]:
    payload = dict(result.payload or {})
    prefix = result.license_prefix
    return {
        "license_mode": "licensed",
        "license_tier": "",
        "license_state": "offline_grace",
        "license_id": f"{prefix}-****" if prefix else "",
        "expires_at": str(payload.get("expires_at") or ""),
        "module_access": "Full optional module set",
    }


def _marker_context_from_offline_grace(result: OfflineGraceResult) -> Dict[str, Any]:
    payload = dict(result.payload or {})
    return {
        "activation_id": payload.get("activation_id"),
        "device_status": str(payload.get("device_status") or ""),
        "license_prefix": result.license_prefix,
        "license_status": "offline_grace",
    }


def enforce_license_before_scan(
    *,
    env: Optional[Dict[str, str]] = None,
    client_factory: Optional[Callable[..., LicenseApiClient]] = None,
    fingerprint_provider: Optional[Callable[[], str]] = None,
    cache_writer: Optional[Callable[..., Any]] = None,
    now_provider: Optional[Callable[[], datetime]] = None,
) -> LicenseGateResult:
    clear_license_gate_verified()
    env = dict(env if env is not None else os.environ)

    if str(env.get(LICENSE_BYPASS_ENV, "") or "").strip() == "local-dev":
        if is_local_dev_environment(env):
            mark_license_gate_verified({
                "bypass_local_dev": True,
                "license_status": "bypassed",
            })
            return LicenseGateResult(
                allowed=True,
                reason="local_dev_bypass",
                message="Local development license bypass is enabled. Do not use this for production scans.",
                context={
                    "license_mode": "local-dev-bypass",
                    "license_tier": "",
                    "license_state": "bypassed",
                    "license_id": "",
                    "expires_at": "",
                    "module_access": "Local development bypass",
                },
                bypass=True,
            )
        return LicenseGateResult(
            allowed=False,
            reason="bypass_not_local",
            message="Local development license bypass requires a local/dev/test environment marker.",
        )

    raw_key = _read_license_key(env)

    if not raw_key:
        return LicenseGateResult(
            allowed=False,
            reason="missing_license_key",
            message="A SentinelHunter license key is required before scanning.",
        )
    manager = LicenseManager()
    status = manager.get_status(update_last_seen=True)

    if status.valid:
        pass
    else:
        pass

    base_url = _api_base_url(env)

    if not base_url:
        return LicenseGateResult(
            allowed=False,
            reason="invalid_license",
            message=status.message,
        )

    response_secret = str(env.get(LICENSE_RESPONSE_SECRET_ENV, "") or "")
    allow_unsigned = (
        str(env.get(ALLOW_UNSIGNED_LOCAL_ENV, "") or "").strip() == "1"
        and is_local_dev_environment(env)
    )

    if not response_secret and not allow_unsigned:
        return LicenseGateResult(
            allowed=False,
            reason="missing_response_secret",
            message="License response verification is not configured.",
        )

    device_fingerprint = fingerprint_provider() if fingerprint_provider else get_device_fingerprint(env=env)
    prefix = license_key_prefix(raw_key)
    factory = client_factory or LicenseApiClient

    client = factory(
    base_url=base_url,
    response_secret=response_secret,
    allow_unsigned_local=allow_unsigned,
    )

    activate_result = client.activate(
        license_key=raw_key,
        device_fingerprint=device_fingerprint,
    )

    if not _is_allowed_response(activate_result):
        error = str(activate_result.error or "").lower()

        if error not in {
            "already_active",
            "already_activated",
            "activated",
        }:
            return LicenseGateResult(
                allowed=False,
                reason=activate_result.error or "activation_failed",
                message=activate_result.message,
            )

    verify_result = client.verify(
        license_key=raw_key,
        device_fingerprint=device_fingerprint,
    )

    if _is_allowed_response(verify_result):
        writer = cache_writer or save_license_cache
        writer(
            api_payload=verify_result.payload,
            license_prefix=prefix,
            api_base_url=base_url,
            env=env,
        )
        mark_license_gate_verified(_marker_context_from_payload(verify_result.payload, prefix))
        return LicenseGateResult(
            allowed=True,
            reason="verified",
            message="SentinelHunter license verified.",
            context=_context_from_payload(verify_result.payload, prefix),
        )

    if str(verify_result.error or "").lower() in ACTIVATION_REQUIRED_ERRORS:
        activate_result = client.activate(
            license_key=raw_key,
            device_fingerprint=device_fingerprint,
        )
        if _is_allowed_response(activate_result):
            writer = cache_writer or save_license_cache
            writer(
                api_payload=activate_result.payload,
                license_prefix=prefix,
                api_base_url=base_url,
                env=env,
            )
            mark_license_gate_verified(_marker_context_from_payload(activate_result.payload, prefix))
            return LicenseGateResult(
                allowed=True,
                reason="activated",
                message="SentinelHunter license activated for this device.",
                context=_context_from_payload(activate_result.payload, prefix),
            )
        return LicenseGateResult(
            allowed=False,
            reason=str(activate_result.error or activate_result.status or "activation_failed"),
            message=_safe_failure_message(activate_result),
        )

    if str(verify_result.error or "").lower() in OFFLINE_GRACE_ERRORS:
        offline_result = validate_offline_grace(
            response_secret=response_secret,
            env=env,
            current_time=now_provider() if now_provider else None,
        )
        if offline_result.allowed:
            mark_license_gate_verified(_marker_context_from_offline_grace(offline_result))
            return LicenseGateResult(
                allowed=True,
                reason="offline_grace",
                message=offline_result.message,
                context=_context_from_offline_grace(offline_result),
            )

    return LicenseGateResult(
        allowed=False,
        reason=str(verify_result.error or verify_result.status or "license_check_failed"),
        message=_safe_failure_message(verify_result),
    )
