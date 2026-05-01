import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.license_api_client import LicenseApiResult, sign_response_payload
from core.license_cache import save_license_cache
from core.license_gate import (
    clear_license_gate_verified,
    enforce_license_before_scan,
    is_license_gate_verified,
    require_license_gate_verified,
)


RAW_KEY = "SH-RAW-SECRET-KEY"
RAW_DEVICE = "raw-device-fingerprint"
RESPONSE_SECRET = "response-secret"
SERVER_TIME = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)


class FakeClient:
    def __init__(self, verify_result):
        self.verify_result = verify_result
        self.verify_calls = []
        self.activate_calls = []

    def verify(self, **kwargs):
        self.verify_calls.append(kwargs)
        return self.verify_result

    def activate(self, **kwargs):
        self.activate_calls.append(kwargs)
        return LicenseApiResult(False, error="activation_failed")


class FakeClientFactory:
    def __init__(self, client):
        self.client = client

    def __call__(self, **_kwargs):
        return self.client


def _format(value):
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _env(temp_dir, extra=None):
    data = {
        "APPDATA": str(temp_dir),
        "SENTINELHUNTER_ENV": "test",
        "SENTINELHUNTER_LICENSE_KEY": RAW_KEY,
        "SENTINELHUNTER_LICENSE_API_BASE_URL": "https://license.example",
        "SENTINELHUNTER_LICENSE_RESPONSE_SECRET": RESPONSE_SECRET,
    }
    if extra:
        data.update(extra)
    return data


def _signed_payload(**overrides):
    payload = {
        "ok": True,
        "status": "valid",
        "license_status": "active",
        "device_status": "active",
        "activation_id": 123,
        "device_limit": 1,
        "expires_at": None,
        "server_time": _format(SERVER_TIME),
    }
    payload.update(overrides)
    payload["signature"] = sign_response_payload(payload, RESPONSE_SECRET)
    return payload


def _write_cache(temp_dir, payload=None):
    api_payload = payload or _signed_payload()
    save_license_cache(
        api_payload=api_payload,
        license_prefix="SH-RAW",
        api_base_url="https://license.example",
        env=_env(temp_dir),
    )
    path = Path(temp_dir) / "SentinelHunter" / "license.state.json"
    cache = json.loads(path.read_text(encoding="utf-8"))
    cache["local_saved_at"] = _format(SERVER_TIME)
    cache["last_local_check_at"] = _format(SERVER_TIME)
    path.write_text(json.dumps(cache), encoding="utf-8")
    return path


def _api_unavailable():
    return LicenseApiResult(False, error="api_unavailable")


class LicenseOfflineGraceTests(unittest.TestCase):
    def setUp(self):
        clear_license_gate_verified()

    def tearDown(self):
        clear_license_gate_verified()

    def test_api_unavailable_with_valid_signed_cache_allows_offline_grace(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            _write_cache(temp_dir)
            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                fingerprint_provider=lambda: RAW_DEVICE,
                now_provider=lambda: SERVER_TIME + timedelta(hours=12),
            )

        self.assertTrue(result.allowed)
        self.assertEqual(result.reason, "offline_grace")
        self.assertIn("offline grace until", result.message)
        self.assertTrue(is_license_gate_verified())
        self.assertEqual(require_license_gate_verified()["license_status"], "offline_grace")

    def test_no_cache_blocks_offline_grace(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                fingerprint_provider=lambda: RAW_DEVICE,
                now_provider=lambda: SERVER_TIME + timedelta(hours=12),
            )

        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "api_unavailable")
        self.assertFalse(is_license_gate_verified())

    def test_invalid_cache_signature_blocks(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            path = _write_cache(temp_dir)
            cache = json.loads(path.read_text(encoding="utf-8"))
            cache["signature"] = "bad"
            path.write_text(json.dumps(cache), encoding="utf-8")

            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                fingerprint_provider=lambda: RAW_DEVICE,
                now_provider=lambda: SERVER_TIME + timedelta(hours=12),
            )

        self.assertFalse(result.allowed)
        self.assertFalse(is_license_gate_verified())

    def test_expired_grace_blocks(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            _write_cache(temp_dir)
            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                fingerprint_provider=lambda: RAW_DEVICE,
                now_provider=lambda: SERVER_TIME + timedelta(hours=73),
            )

        self.assertFalse(result.allowed)
        self.assertFalse(is_license_gate_verified())

    def test_expires_at_before_grace_blocks_after_license_expiry(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            _write_cache(temp_dir, _signed_payload(expires_at=_format(SERVER_TIME + timedelta(hours=6))))
            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                fingerprint_provider=lambda: RAW_DEVICE,
                now_provider=lambda: SERVER_TIME + timedelta(hours=7),
            )

        self.assertFalse(result.allowed)

    def test_revoked_or_inactive_cached_license_blocks(self):
        for status in ("revoked", "inactive", "expired"):
            with self.subTest(status=status), tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
                _write_cache(temp_dir, _signed_payload(license_status=status))
                result = enforce_license_before_scan(
                    env=_env(temp_dir),
                    client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                    fingerprint_provider=lambda: RAW_DEVICE,
                    now_provider=lambda: SERVER_TIME + timedelta(hours=12),
                )

                self.assertFalse(result.allowed)

    def test_reset_or_deactivated_cached_device_blocks(self):
        for status in ("reset", "deactivated"):
            with self.subTest(status=status), tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
                _write_cache(temp_dir, _signed_payload(device_status=status))
                result = enforce_license_before_scan(
                    env=_env(temp_dir),
                    client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                    fingerprint_provider=lambda: RAW_DEVICE,
                    now_provider=lambda: SERVER_TIME + timedelta(hours=12),
                )

                self.assertFalse(result.allowed)

    def test_clock_rollback_blocks(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            path = _write_cache(temp_dir)
            cache = json.loads(path.read_text(encoding="utf-8"))
            cache["last_local_check_at"] = _format(SERVER_TIME + timedelta(hours=12))
            path.write_text(json.dumps(cache), encoding="utf-8")

            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(_api_unavailable())),
                fingerprint_provider=lambda: RAW_DEVICE,
                now_provider=lambda: SERVER_TIME + timedelta(hours=11, minutes=40),
            )

        self.assertFalse(result.allowed)

    def test_explicit_server_denial_does_not_use_offline_grace(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            _write_cache(temp_dir)
            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(LicenseApiResult(False, error="revoked"))),
                fingerprint_provider=lambda: RAW_DEVICE,
                now_provider=lambda: SERVER_TIME + timedelta(hours=12),
            )

        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "revoked")
        self.assertFalse(is_license_gate_verified())

    def test_cache_stores_only_sanitized_data(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            path = _write_cache(temp_dir)
            rendered = path.read_text(encoding="utf-8")

        self.assertNotIn(RAW_KEY, rendered)
        self.assertNotIn(RAW_DEVICE, rendered)
        self.assertNotIn(RESPONSE_SECRET, rendered)
        self.assertNotIn("raw-device", rendered)


if __name__ == "__main__":
    unittest.main()
