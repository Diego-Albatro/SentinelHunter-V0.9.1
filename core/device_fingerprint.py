"""Privacy-safe device fingerprint helper for license activation."""

from __future__ import annotations

import hashlib
import os
import platform
import re
import secrets
import subprocess
from pathlib import Path
from typing import Dict, Optional

from core.license_cache import get_license_storage_dir


NAMESPACE = "SentinelHunter"
SCHEMA_VERSION = "v1"
INSTALL_ID_FILENAME = "install.id"


def _normalize_identifier(value: str) -> str:
    return re.sub(r"\s+", "", str(value or "").strip().lower())


def _read_windows_machine_guid() -> str:
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
        return str(value or "")
    except Exception:
        return ""


def _read_linux_machine_id() -> str:
    for raw_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        path = Path(raw_path)
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return value
    return ""


def _read_macos_platform_uuid() -> str:
    try:
        completed = subprocess.run(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""

    match = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', completed.stdout or "")
    return match.group(1) if match else ""


def get_platform_identifier() -> str:
    system = platform.system().lower()
    if system == "windows":
        return _normalize_identifier(_read_windows_machine_guid())
    if system == "darwin":
        return _normalize_identifier(_read_macos_platform_uuid())
    if system == "linux":
        return _normalize_identifier(_read_linux_machine_id())
    return ""


def _load_or_create_fallback_install_id(env: Optional[Dict[str, str]] = None) -> str:
    root = get_license_storage_dir(env)
    path = root / INSTALL_ID_FILENAME
    try:
        existing = path.read_text(encoding="utf-8").strip()
    except OSError:
        existing = ""

    if existing:
        return _normalize_identifier(existing)

    root.mkdir(parents=True, exist_ok=True)
    install_id = secrets.token_hex(32)
    path.write_text(install_id + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return install_id


def derive_device_fingerprint(platform_identifier: str) -> str:
    normalized = _normalize_identifier(platform_identifier)
    material = f"{NAMESPACE}:{SCHEMA_VERSION}:{normalized}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def get_device_fingerprint(
    env: Optional[Dict[str, str]] = None,
    platform_identifier: Optional[str] = None,
) -> str:
    raw_identifier = (
        _normalize_identifier(platform_identifier)
        if platform_identifier is not None
        else get_platform_identifier()
    )
    if not raw_identifier:
        raw_identifier = _load_or_create_fallback_install_id(env)
    return derive_device_fingerprint(raw_identifier)
