"""Sanitized local license cache helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hmac
from typing import Any, Dict, Optional

from core.license_api_client import sign_response_payload


STATE_FILENAME = "license.state.json"
DEFAULT_OFFLINE_GRACE_HOURS = 72
MAX_OFFLINE_GRACE_HOURS = 168
CLOCK_ROLLBACK_TOLERANCE_MINUTES = 10
SAFE_PAYLOAD_FIELDS = {
    "activation_id",
    "device_limit",
    "device_status",
    "expires_at",
    "license_status",
    "offline_grace_until",
    "ok",
    "server_time",
    "status",
}
REQUIRED_CACHE_FIELDS = {
    "license_prefix",
    "activation_id",
    "license_status",
    "device_status",
    "device_limit",
    "expires_at",
    "server_time",
    "last_verified_at",
    "signature",
    "signed_payload",
    "api_base_url",
}


@dataclass(frozen=True)
class OfflineGraceResult:
    allowed: bool
    reason: str
    message: str
    payload: Dict[str, Any] = field(default_factory=dict)
    license_prefix: str = ""
    grace_until: str = ""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_time(value: Any) -> Optional[datetime]:
    raw = str(value or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def configured_offline_grace_hours(env: Optional[Dict[str, str]] = None) -> int:
    env = env if env is not None else os.environ
    raw = str(env.get("SENTINELHUNTER_LICENSE_OFFLINE_GRACE_HOURS", "") or "").strip()
    if not raw:
        return DEFAULT_OFFLINE_GRACE_HOURS
    try:
        parsed = int(float(raw))
    except ValueError:
        return DEFAULT_OFFLINE_GRACE_HOURS
    return max(0, min(MAX_OFFLINE_GRACE_HOURS, parsed))


def get_license_storage_dir(env: Optional[Dict[str, str]] = None) -> Path:
    env = env if env is not None else os.environ
    appdata = env.get("APPDATA")
    if appdata:
        return Path(appdata) / "SentinelHunter"

    xdg_config = env.get("XDG_CONFIG_HOME")
    if xdg_config:
        return Path(xdg_config) / "sentinelhunter"

    return Path.home() / ".sentinelhunter"


def get_license_state_path(env: Optional[Dict[str, str]] = None) -> Path:
    return get_license_storage_dir(env) / STATE_FILENAME


def load_license_cache(env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    path = get_license_state_path(env)
    if not path.exists():
        return {}

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}

    return data if isinstance(data, dict) else {}


def save_license_cache(
    *,
    api_payload: Dict[str, Any],
    license_prefix: str,
    api_base_url: str,
    env: Optional[Dict[str, str]] = None,
) -> Path:
    path = get_license_state_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    now = _format_utc(_utc_now())

    safe_payload = {
        key: value
        for key, value in dict(api_payload or {}).items()
        if key in SAFE_PAYLOAD_FIELDS
    }
    data = {
        "license_prefix": str(license_prefix or ""),
        "activation_id": safe_payload.get("activation_id"),
        "license_status": str(safe_payload.get("license_status") or ""),
        "device_status": str(safe_payload.get("device_status") or ""),
        "device_limit": safe_payload.get("device_limit"),
        "expires_at": safe_payload.get("expires_at"),
        "last_verified_at": safe_payload.get("server_time"),
        "server_time": safe_payload.get("server_time"),
        "signature": str((api_payload or {}).get("signature") or ""),
        "signed_payload": safe_payload,
        "api_base_url": str(api_base_url or ""),
        "local_saved_at": now,
        "last_local_check_at": now,
    }

    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def update_license_cache_local_check(
    *,
    checked_at: datetime,
    env: Optional[Dict[str, str]] = None,
) -> None:
    path = get_license_state_path(env)
    data = load_license_cache(env)
    if not data:
        return
    data["last_local_check_at"] = _format_utc(checked_at)
    try:
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
    except OSError:
        return


def _verify_cached_signature(cache: Dict[str, Any], response_secret: str) -> bool:
    signature = str(cache.get("signature") or "")
    signed_payload = cache.get("signed_payload")
    if not signature or not isinstance(signed_payload, dict) or not response_secret:
        return False
    payload_with_signature = dict(signed_payload)
    payload_with_signature["signature"] = signature
    expected = sign_response_payload(payload_with_signature, response_secret)
    return hmac.compare_digest(signature.lower(), expected.lower())


def validate_offline_grace(
    *,
    response_secret: str,
    env: Optional[Dict[str, str]] = None,
    current_time: Optional[datetime] = None,
    grace_hours: Optional[int] = None,
) -> OfflineGraceResult:
    cache = load_license_cache(env)
    if not cache:
        return OfflineGraceResult(False, "offline_cache_missing", "No offline license cache is available.")

    missing_fields = [field for field in REQUIRED_CACHE_FIELDS if field not in cache]
    if missing_fields:
        return OfflineGraceResult(False, "offline_cache_incomplete", "Offline license cache is incomplete.")

    if not response_secret:
        return OfflineGraceResult(False, "missing_response_secret", "License response verification is not configured.")

    signed_payload = cache.get("signed_payload")
    if not isinstance(signed_payload, dict):
        return OfflineGraceResult(False, "offline_cache_invalid", "Offline license cache is invalid.")

    if not _verify_cached_signature(cache, response_secret):
        return OfflineGraceResult(False, "offline_cache_invalid_signature", "Offline license cache signature is invalid.")

    license_status = str(signed_payload.get("license_status") or cache.get("license_status") or "").lower()
    device_status = str(signed_payload.get("device_status") or cache.get("device_status") or "").lower()
    if license_status != "active":
        return OfflineGraceResult(False, f"offline_license_{license_status or 'invalid'}", "Cached license status is not active.")
    if device_status != "active":
        return OfflineGraceResult(False, f"offline_device_{device_status or 'invalid'}", "Cached device status is not active.")

    now = (current_time or _utc_now()).astimezone(timezone.utc).replace(microsecond=0)
    last_local_check = _parse_time(cache.get("last_local_check_at"))
    if last_local_check and now < last_local_check - timedelta(minutes=CLOCK_ROLLBACK_TOLERANCE_MINUTES):
        return OfflineGraceResult(False, "clock_rollback_detected", "Local clock moved backwards; license check failed closed.")

    server_time = _parse_time(signed_payload.get("server_time") or cache.get("server_time"))
    if server_time is None:
        return OfflineGraceResult(False, "offline_cache_missing_server_time", "Offline license cache is missing server time.")

    selected_grace_hours = configured_offline_grace_hours(env) if grace_hours is None else grace_hours
    selected_grace_hours = max(0, min(MAX_OFFLINE_GRACE_HOURS, int(selected_grace_hours)))
    grace_until = server_time + timedelta(hours=selected_grace_hours)

    expires_at = _parse_time(signed_payload.get("expires_at") or cache.get("expires_at"))
    if expires_at is not None:
        grace_until = min(grace_until, expires_at)

    signed_grace_until = _parse_time(signed_payload.get("offline_grace_until"))
    if signed_grace_until is not None:
        grace_until = min(grace_until, signed_grace_until)

    if now > grace_until:
        return OfflineGraceResult(False, "offline_grace_expired", "Offline license grace period has expired.")

    update_license_cache_local_check(checked_at=now, env=env)
    return OfflineGraceResult(
        True,
        "offline_grace",
        f"License API unavailable; using offline grace until {_format_utc(grace_until)}.",
        payload=dict(signed_payload),
        license_prefix=str(cache.get("license_prefix") or ""),
        grace_until=_format_utc(grace_until),
    )
