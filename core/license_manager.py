"""Local SentinelHunter license foundation.

This first slice keeps license handling offline and centralized so scan gating can
be enforced consistently without changing scan-stage contracts. The key format uses
structured payload parsing, HMAC integrity validation, and local runtime state
tracking for offline entitlement enforcement without changing the CLI contract.
"""

import base64
import hmac
import hashlib
import json
import os
import socket

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from core.license_api_client import LicenseApiClient


@dataclass(frozen=True)
class LicenseStatus:
    valid: bool
    reason: str
    message: str
    source: str
    storage_path: str
    state_path: str
    raw_key: str = ""
    license_id: str = ""
    tier: str = ""
    customer: str = ""
    issued_at: str = ""
    expires_at: str = ""
    last_seen_at: str = ""
    state: str = ""


class LicenseManager:
    ENV_VAR = "SENTINELHUNTER_LICENSE_KEY"
    KEY_PREFIX = "SHLK1"
    PRODUCT_NAME = "SentinelHunter"
    PAID_TIERS = {"pro", "enterprise", "commercial", "private"}
    TESTER_TIERS = {"tester"}
    STATUS_STATES = {"valid", "missing", "invalid", "expired", "dev", "tester"}
    PAID_TIER_LICENSE_PREFIXES = {
        "commercial": "COMM",
        "enterprise": "ENT",
        "private": "PRIV",
        "pro": "PRO",
    }
    MODULE_ACCESS_CORE_LABEL = "Core + selected safe modules"
    MODULE_ACCESS_FULL_LABEL = "Full optional module set"
    MODULE_ACCESS_BLOCKED_LABEL = "Scan blocked until license activation"
    SIGNING_KEY = b"sentinelhunter-license-v1-offline"
    STATE_FILENAME = "license.state.json"

    def __init__(self, env=None):
        self._env = env if env is not None else os.environ
        self.license_path = self._resolve_license_path()
        self.state_path = os.path.join(
            os.path.dirname(self.license_path),
            self.STATE_FILENAME
        )

    def _resolve_license_path(self):
        appdata = self._env.get("APPDATA")
        if appdata:
            return os.path.join(appdata, "SentinelHunter", "license.key")

        xdg_config = self._env.get("XDG_CONFIG_HOME")
        if xdg_config:
            return os.path.join(xdg_config, "sentinelhunter", "license.key")

        return os.path.join(
            os.path.expanduser("~"),
            ".sentinelhunter",
            "license.key"
        )

    def _now(self):
        return datetime.now(timezone.utc).replace(microsecond=0)

    def _format_timestamp(self, value):
        return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def _parse_timestamp(self, value):
        normalized = str(value or "").strip()
        if not normalized:
            raise ValueError("Missing timestamp value.")

        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"

        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)

    def _parse_duration_delta(self, duration):
        raw_value = str(duration or "").strip().lower()
        if not raw_value:
            raise ValueError("Duration must be a positive duration, such as 5m, 2h, 14, or 14d.")

        unit = "d"
        if raw_value[-1].isalpha():
            unit = raw_value[-1]
            raw_value = raw_value[:-1].strip()

        try:
            parsed_value = int(raw_value)
        except (TypeError, ValueError) as exc:
            raise ValueError("Duration must be a positive duration, such as 5m, 2h, 14, or 14d.") from exc

        if parsed_value <= 0 or unit not in {"m", "h", "d"}:
            raise ValueError("Duration must be a positive duration, such as 5m, 2h, 14, or 14d.")

        if unit == "m":
            return timedelta(minutes=parsed_value)
        if unit == "h":
            return timedelta(hours=parsed_value)
        return timedelta(days=parsed_value)

    def _parse_days_valid(self, days_valid):
        return self._parse_duration_delta(days_valid)

    def _build_status(
        self,
        valid,
        reason,
        message,
        source,
        raw_key="",
        payload=None
    ):
        payload = payload or {}
        state = self._normalize_status_state(valid, reason, payload)

        return LicenseStatus(
            valid=bool(valid),
            reason=state,
            message=message,
            source=source,
            storage_path=self.license_path,
            state_path=self.state_path,
            raw_key=raw_key,
            license_id=str(payload.get("license_id", "") or ""),
            tier=str(payload.get("tier", "") or ""),
            customer=str(payload.get("customer", "") or ""),
            issued_at=str(payload.get("issued_at", "") or ""),
            expires_at=str(payload.get("expires_at", "") or ""),
            state=state
        )

    def _normalize_status_state(self, valid, reason, payload=None):
        payload = payload or {}
        normalized = str(reason or "").strip().lower()
        tier = str(payload.get("tier", "") or "").strip().lower()

        if valid and tier in self.TESTER_TIERS:
            return "tester"

        if valid and (
            str(payload.get("issued_by", "") or "").lower() == "development-test"
            or str(payload.get("license_id", "") or "").upper().startswith("DEV-")
        ):
            return "dev"

        if normalized == "time_inconsistent":
            return "invalid"

        if normalized in self.STATUS_STATES:
            return normalized

        if valid:
            return "valid"

        return "invalid"

    def _load_state(self):
        if not os.path.exists(self.state_path):
            return {}

        try:
            with open(self.state_path, "r", encoding="utf-8-sig") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return {}

        if not isinstance(data, dict):
            return {}

        return data

    def _write_state(self, *, last_seen_at, license_id):
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)

        with open(self.state_path, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "last_seen_at": last_seen_at,
                    "license_id": license_id
                },
                handle,
                indent=2
            )
            handle.write("\n")

    def _read_configured_key(self):
        env_key = str(self._env.get(self.ENV_VAR, "") or "").strip()
        if env_key:
            return env_key, "environment variable"

        if not os.path.exists(self.license_path):
            return "", "none"

        try:
            with open(self.license_path, "r", encoding="utf-8") as handle:
                file_key = handle.read().strip()
        except OSError:
            return None, "license file"

        if not file_key:
            return None, "license file"

        return file_key, "license file"

    def read_configured_license_key(self):
        """Return the configured key for portal gating without printing it."""
        return self._read_configured_key()

    def _build_signature(self, payload_segment):
        return hmac.new(
            self.SIGNING_KEY,
            payload_segment.encode("ascii"),
            hashlib.sha256
        ).hexdigest().upper()

    def _decode_payload_segment(self, payload_segment):
        padding = "=" * (-len(payload_segment) % 4)
        decoded = base64.urlsafe_b64decode((payload_segment + padding).encode("ascii"))
        return json.loads(decoded.decode("utf-8"))

    def _encode_payload_segment(self, payload):
        payload_bytes = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":")
        ).encode("utf-8")
        return base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")

    def build_key(self, payload):
        payload_segment = self._encode_payload_segment(payload)
        signature = self._build_signature(payload_segment)
        return f"{self.KEY_PREFIX}.{payload_segment}.{signature}"

    def _validate_raw_key(self, raw_key, source, update_last_seen=False):
        parts = str(raw_key or "").strip().split(".")
        if len(parts) != 3 or parts[0] != self.KEY_PREFIX:
            return self._build_status(
                valid=False,
                reason="invalid",
                message="Configured license is invalid.",
                source=source,
                raw_key=raw_key
            )

        _, payload_segment, signature = parts
        expected_signature = self._build_signature(payload_segment)
        if not hmac.compare_digest(signature.upper(), expected_signature):
            return self._build_status(
                valid=False,
                reason="invalid",
                message="Configured license is invalid.",
                source=source,
                raw_key=raw_key
            )

        try:
            payload = self._decode_payload_segment(payload_segment)
        except Exception:
            return self._build_status(
                valid=False,
                reason="invalid",
                message="Configured license is invalid.",
                source=source,
                raw_key=raw_key
            )

        if not isinstance(payload, dict):
            return self._build_status(
                valid=False,
                reason="invalid",
                message="Configured license is invalid.",
                source=source,
                raw_key=raw_key
            )

        product_name = str(payload.get("product", "") or "").strip()
        license_id = str(payload.get("license_id", "") or "").strip()
        tier = str(payload.get("tier", "") or "").strip().lower()
        issued_at = str(payload.get("issued_at", "") or "").strip()
        expires_at = str(payload.get("expires_at", "") or "").strip()

        if product_name != self.PRODUCT_NAME or not license_id or not tier or not issued_at or not expires_at:
            return self._build_status(
                valid=False,
                reason="invalid",
                message="Configured license is invalid.",
                source=source,
                raw_key=raw_key
            )

        if expires_at:
            try:
                issued_dt = self._parse_timestamp(issued_at)
                expires_dt = self._parse_timestamp(expires_at)
            except ValueError:
                return self._build_status(
                    valid=False,
                    reason="invalid",
                    message="Configured license is invalid.",
                    source=source,
                    raw_key=raw_key
                )

            if expires_dt <= issued_dt:
                return self._build_status(
                    valid=False,
                    reason="invalid",
                    message="Configured license is invalid.",
                    source=source,
                    raw_key=raw_key,
                    payload=payload
                )

            now = self._now()
            if now < issued_dt:
                return self._build_status(
                    valid=False,
                    reason="time_inconsistent",
                    message="System time inconsistency detected.",
                    source=source,
                    raw_key=raw_key,
                    payload=payload
                )

            state = self._load_state()
            last_seen_at = str(state.get("last_seen_at", "") or "").strip()
            if last_seen_at:
                try:
                    last_seen_dt = self._parse_timestamp(last_seen_at)
                except ValueError:
                    return self._build_status(
                        valid=False,
                        reason="time_inconsistent",
                        message="System time inconsistency detected.",
                        source=source,
                        raw_key=raw_key,
                        payload=payload
                    )

                if now < last_seen_dt:
                    tampered_status = self._build_status(
                        valid=False,
                        reason="time_inconsistent",
                        message="System time inconsistency detected.",
                        source=source,
                        raw_key=raw_key,
                        payload=payload
                    )
                    return replace(tampered_status, last_seen_at=last_seen_at)

            if now >= expires_dt:
                expired_status = self._build_status(
                    valid=False,
                    reason="expired",
                    message="Configured license has expired.",
                    source=source,
                    raw_key=raw_key,
                    payload=payload
                )
                return replace(expired_status, last_seen_at=last_seen_at)

            if update_last_seen:
                last_seen_at = self._format_timestamp(now)
                self._write_state(
                    last_seen_at=last_seen_at,
                    license_id=license_id
                )

        payload["tier"] = tier

        valid_status = self._build_status(
            valid=True,
            reason="valid",
            message="Valid license loaded.",
            source=source,
            raw_key=raw_key,
            payload=payload
        )

        return replace(valid_status, last_seen_at=last_seen_at)

    def get_status(self, update_last_seen=False):
        raw_key, source = self._read_configured_key()

        if source == "none":
            return self._build_status(
                valid=False,
                reason="missing",
                message="No license is configured.",
                source=source,
            )

        if raw_key is None:
            return self._build_status(
                valid=False,
                reason="invalid",
                message="Configured license is invalid.",
                source=source,
            )

        raw_key = str(raw_key).strip()

        if raw_key.startswith("SH-"):
            try:
                client = LicenseApiClient(
                    base_url=self._env.get(
                        "SENTINELHUNTER_LICENSE_API_BASE_URL",
                        "https://sentinelhunter.loopteck.com",
                    ),
                    response_secret=self._env.get(
                        "SENTINELHUNTER_LICENSE_RESPONSE_SECRET",
                        "",
                    ),
                )

                result = client.verify(
                    license_key=raw_key,
                    device_fingerprint=socket.gethostname(),
                )

                if not result.ok:
                    return self._build_status(
                        valid=False,
                        reason="invalid",
                        message=result.message,
                        source="license server",
                        raw_key=raw_key,
                    )

                payload = dict(result.payload)
                payload["license_id"] = str(payload.get("license_id", payload.get("activation_id", "")))
                payload["tier"] = str(payload.get("tier", "pro"))
                payload["customer"] = str(payload.get("customer", "Licensed User"))
                payload["issued_at"] = str(payload.get("issued_at", payload.get("server_time", "")))
                payload["expires_at"] = str(payload.get("expires_at", ""))
                payload["product"] = self.PRODUCT_NAME

                return self._build_status(
                    valid=True,
                    reason="valid",
                    message="Valid license loaded.",
                    source="license server",
                    raw_key=raw_key,
                    payload=payload,
                )

            except Exception as exc:
                return self._build_status(
                    valid=False,
                    reason="invalid",
                    message=str(exc),
                    source="license server",
                    raw_key=raw_key,
                )

        return self._validate_raw_key(
            raw_key,
            source,
            update_last_seen=update_last_seen,
        )

    def activate(self, raw_key):

        raw_key = str(raw_key).strip()

        if not raw_key:
            return self._build_status(
                valid=False,
                reason="missing",
                message="No license key provided.",
                source="manual activation",
            )

        device_fingerprint = socket.gethostname()

        client = LicenseApiClient(
            base_url=self._env.get(
                "SENTINELHUNTER_LICENSE_API_BASE_URL",
                "https://sentinelhunter.loopteck.com"
            ),
            response_secret=self._env.get(
                "SENTINELHUNTER_LICENSE_RESPONSE_SECRET",
                ""
            ),
        )

        result = client.activate(
            license_key=raw_key,
            device_fingerprint=device_fingerprint,
        )

        if not result.ok:
            return self._build_status(
                valid=False,
                reason="invalid",
                message=result.message or "License activation failed.",
                source="license server",
                raw_key=raw_key,
            )

        os.makedirs(os.path.dirname(self.license_path), exist_ok=True)

        with open(self.license_path, "w", encoding="utf-8") as f:
            f.write(raw_key.strip())
            f.write("\n")

        return self._build_status(
            valid=True,
            reason="valid",
            message=result.message or "License activated successfully.",
            source="license server",
            raw_key=raw_key,
            payload={
                "license_id": str(result.payload.get("activation_id", "")),
                "tier": str(result.payload.get("license_status", "active")),
                "customer": "",
                "issued_at": "",
                "expires_at": str(result.payload.get("expires_at", "")),
            },
        )

    def issue_development_key(self, customer="Development Test", tier="pro", days_valid=30):
        normalized_customer = str(customer or "").strip()
        normalized_tier = str(tier or "").strip().lower()

        if not normalized_customer:
            raise ValueError("Customer name is required for a development test license.")

        if normalized_tier not in self.PAID_TIERS:
            raise ValueError(
                "Unsupported paid tier. Choose one of: "
                f"{', '.join(sorted(self.PAID_TIERS))}"
            )

        duration_delta = self._parse_days_valid(days_valid)

        issued_at = self._now()
        payload = {
            "product": self.PRODUCT_NAME,
            "license_id": f"DEV-{uuid4().hex[:12].upper()}",
            "tier": normalized_tier,
            "customer": normalized_customer,
            "issued_at": self._format_timestamp(issued_at),
            "expires_at": self._format_timestamp(issued_at + duration_delta),
            "issued_by": "development-test"
        }

        return self.build_key(payload), payload

    def issue_tester_key(self, tester="Private Tester", days_valid=14):
        normalized_tester = str(tester or "").strip()

        if not normalized_tester:
            raise ValueError("Tester name is required for a tester license.")

        duration_delta = self._parse_days_valid(days_valid)

        issued_at = self._now()
        payload = {
            "product": self.PRODUCT_NAME,
            "license_id": f"TEST-{uuid4().hex[:12].upper()}",
            "tier": "tester",
            "customer": normalized_tester,
            "issued_at": self._format_timestamp(issued_at),
            "expires_at": self._format_timestamp(issued_at + duration_delta),
            "issued_by": "private-tester"
        }

        return self.build_key(payload), payload

    def issue_paid_key(self, customer, tier="pro", days_valid=365):
        normalized_customer = str(customer or "").strip()
        normalized_tier = str(tier or "").strip().lower()

        if not normalized_customer:
            raise ValueError("Customer name is required for a paid/private license.")

        if normalized_tier not in self.PAID_TIERS:
            raise ValueError(
                "Unsupported paid tier. Choose one of: "
                f"{', '.join(sorted(self.PAID_TIERS))}"
            )

        duration_delta = self._parse_days_valid(days_valid)
        issued_at = self._now()
        license_prefix = self.PAID_TIER_LICENSE_PREFIXES.get(normalized_tier, "PAID")
        payload = {
            "product": self.PRODUCT_NAME,
            "license_id": f"{license_prefix}-{uuid4().hex[:12].upper()}",
            "tier": normalized_tier,
            "customer": normalized_customer,
            "issued_at": self._format_timestamp(issued_at),
            "expires_at": self._format_timestamp(issued_at + duration_delta),
            "issued_by": "paid-private"
        }

        return self.build_key(payload), payload

    def has_valid_license(self):
        status = self.get_status(update_last_seen=True)

        if status.valid:
            return True

        license_key, source = self.read_configured_license_key()

        if not license_key:
            return False

        try:
            device_fingerprint = socket.gethostname()

            client = LicenseApiClient(
                base_url=self._env.get(
                    "SENTINELHUNTER_LICENSE_API_BASE_URL",
                    "https://sentinelhunter.loopteck.com"
                ),
                response_secret=self._env.get(
                    "SENTINELHUNTER_LICENSE_RESPONSE_SECRET",
                    ""
                )
            )

            result = client.verify(
                license_key=license_key,
                device_fingerprint=device_fingerprint
            )

            return result.ok

        except Exception:
            return False

    def get_tier(self):
        status = self.get_status()
        if not status.valid:
            return "free"
        return status.tier or "free"

    def is_paid(self):
        return self.get_module_access_policy().get("full_access", False)

    def _mask_license_id(self, license_id):
        text = str(license_id or "").strip()
        if not text:
            return ""
        if "-" in text:
            return f"{text.split('-', 1)[0]}-****"
        if len(text) <= 4:
            return "****"
        return f"{text[:4]}****"

    def get_license_context(self, status=None):
        status = status or self.get_status()
        policy = self.get_module_access_policy(status)
        state = str(getattr(status, "state", "") or status.reason or "").lower()
        tier = str(status.tier or "").lower()

        if state == "tester" or tier in self.TESTER_TIERS:
            mode = "tester"
        elif state == "dev":
            mode = "dev"
        elif status.valid:
            mode = "licensed"
        else:
            mode = "unlicensed"

        return {
            "license_mode": mode,
            "license_tier": tier or "",
            "license_state": "valid" if status.valid else (state or "invalid"),
            "license_id": self._mask_license_id(status.license_id),
            "expires_at": status.expires_at or "",
            "module_access": policy.get("module_access", self.MODULE_ACCESS_CORE_LABEL),
        }

    def get_module_access_policy(self, status=None):
        status = status or self.get_status()
        state = str(getattr(status, "state", "") or status.reason or "").lower()
        tier = str(status.tier or "").lower()

        if not status.valid:
            return {
                "mode": "Unlicensed",
                "module_access": self.MODULE_ACCESS_BLOCKED_LABEL,
                "full_access": False
            }

        if state == "tester" or tier in self.TESTER_TIERS:
            return {
                "mode": "Tester",
                "module_access": self.MODULE_ACCESS_CORE_LABEL,
                "full_access": False
            }

        if state == "dev":
            return {
                "mode": "Development/Test",
                "module_access": self.MODULE_ACCESS_FULL_LABEL,
                "full_access": True
            }

        if tier in self.PAID_TIERS:
            return {
                "mode": str(tier or "licensed").upper(),
                "module_access": self.MODULE_ACCESS_FULL_LABEL,
                "full_access": True
            }

        return {
            "mode": "Licensed",
            "module_access": self.MODULE_ACCESS_CORE_LABEL,
            "full_access": False
        }
