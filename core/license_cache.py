"""Sanitized local license cache helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional


STATE_FILENAME = "license.state.json"
SAFE_PAYLOAD_FIELDS = {
    "activation_id",
    "device_limit",
    "device_status",
    "expires_at",
    "license_status",
    "server_time",
    "status",
}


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
    }

    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path
