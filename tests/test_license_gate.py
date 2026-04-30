import json
import tempfile
import unittest
from pathlib import Path

from core.license_api_client import LicenseApiResult
from core.license_gate import (
    clear_license_gate_verified,
    enforce_license_before_scan,
    is_license_gate_verified,
    license_gate_verified_context,
)


RAW_KEY = "SH-RAW-SECRET-KEY"
RAW_DEVICE = "raw-device-fingerprint"


class FakeClient:
    def __init__(self, verify_result, activate_result=None):
        self.verify_result = verify_result
        self.activate_result = activate_result
        self.verify_calls = []
        self.activate_calls = []

    def verify(self, **kwargs):
        self.verify_calls.append(kwargs)
        return self.verify_result

    def activate(self, **kwargs):
        self.activate_calls.append(kwargs)
        return self.activate_result or LicenseApiResult(False, error="activation_failed")


class FakeClientFactory:
    def __init__(self, client):
        self.client = client
        self.kwargs = None

    def __call__(self, **kwargs):
        self.kwargs = kwargs
        return self.client


def _env(tmp_path, extra=None):
    data = {
        "APPDATA": str(tmp_path),
        "SENTINELHUNTER_ENV": "test",
        "SENTINELHUNTER_LICENSE_KEY": RAW_KEY,
        "SENTINELHUNTER_LICENSE_API_BASE_URL": "https://license.example",
        "SENTINELHUNTER_LICENSE_RESPONSE_SECRET": "response-secret",
    }
    if extra:
        data.update(extra)
    return data


def _success(status="valid"):
    return LicenseApiResult(
        True,
        status=status,
        payload={
            "ok": True,
            "status": status,
            "license_status": "active",
            "device_status": "active",
            "activation_id": 123,
            "device_limit": 1,
            "expires_at": None,
            "server_time": "2026-01-01T00:00:00Z",
            "signature": "signed",
        },
    )


class LicenseGateTests(unittest.TestCase):
    def setUp(self):
        clear_license_gate_verified()

    def tearDown(self):
        clear_license_gate_verified()

    def test_valid_verify_allows_gate_and_writes_sanitized_cache(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            client = FakeClient(_success("valid"))

            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(client),
                fingerprint_provider=lambda: RAW_DEVICE,
            )

            cache_path = Path(temp_dir) / "SentinelHunter" / "license.state.json"
            cache = json.loads(cache_path.read_text(encoding="utf-8"))

        self.assertTrue(result.allowed)
        self.assertEqual(result.reason, "verified")
        self.assertEqual(cache["license_prefix"], "SH-RAW")
        rendered = json.dumps(cache)
        self.assertNotIn(RAW_KEY, rendered)
        self.assertNotIn(RAW_DEVICE, rendered)
        self.assertTrue(is_license_gate_verified())
        marker = license_gate_verified_context()
        self.assertEqual(marker["license_prefix"], "SH-RAW")
        self.assertEqual(marker["license_status"], "active")
        self.assertEqual(marker["device_status"], "active")
        self.assertEqual(marker["activation_id"], 123)
        self.assertIn("verified_at", marker)
        marker_rendered = json.dumps(marker)
        self.assertNotIn(RAW_KEY, marker_rendered)
        self.assertNotIn(RAW_DEVICE, marker_rendered)

    def test_blocking_license_states_block_scan(self):
        for error_code in ("revoked", "inactive", "expired", "device_limit_reached"):
            with self.subTest(error_code=error_code), tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
                client = FakeClient(
                    LicenseApiResult(False, error=error_code, message=f"{error_code} {RAW_KEY} {RAW_DEVICE}")
                )

                result = enforce_license_before_scan(
                    env=_env(temp_dir),
                    client_factory=FakeClientFactory(client),
                    fingerprint_provider=lambda: RAW_DEVICE,
                )

                self.assertFalse(result.allowed)
                self.assertNotIn(RAW_KEY, result.message)
                self.assertNotIn(RAW_DEVICE, result.message)
                self.assertFalse(is_license_gate_verified())

    def test_missing_license_key_blocks(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            env = _env(temp_dir, {"SENTINELHUNTER_LICENSE_KEY": ""})

            result = enforce_license_before_scan(env=env)

        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "missing_license_key")
        self.assertFalse(is_license_gate_verified())

    def test_device_not_activated_triggers_activate(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            client = FakeClient(
                LicenseApiResult(False, error="device_not_activated"),
                activate_result=_success("activated"),
            )

            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(client),
                fingerprint_provider=lambda: RAW_DEVICE,
            )

        self.assertTrue(result.allowed)
        self.assertEqual(result.reason, "activated")
        self.assertEqual(len(client.activate_calls), 1)
        self.assertTrue(is_license_gate_verified())
        self.assertEqual(license_gate_verified_context()["license_prefix"], "SH-RAW")

    def test_api_unavailable_blocks_for_now(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            client = FakeClient(LicenseApiResult(False, error="api_unavailable"))

            result = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(client),
                fingerprint_provider=lambda: RAW_DEVICE,
            )

        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "api_unavailable")
        self.assertFalse(is_license_gate_verified())

    def test_local_dev_bypass_requires_local_marker(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            result = enforce_license_before_scan(env={
                "APPDATA": temp_dir,
                "SENTINELHUNTER_LICENSE_BYPASS": "local-dev",
                "SENTINELHUNTER_ENV": "test",
            })

        self.assertTrue(result.allowed)
        self.assertTrue(result.bypass)
        self.assertTrue(is_license_gate_verified())
        marker = license_gate_verified_context()
        self.assertTrue(marker["bypass_local_dev"])
        self.assertEqual(marker["license_status"], "bypassed")

    def test_local_dev_bypass_blocks_without_local_marker(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            result = enforce_license_before_scan(env={
                "APPDATA": temp_dir,
                "SENTINELHUNTER_LICENSE_BYPASS": "local-dev",
                "SENTINELHUNTER_ENV": "production",
            })

        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "bypass_not_local")
        self.assertFalse(is_license_gate_verified())

    def test_failed_gate_clears_previous_success_marker(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            allowed_client = FakeClient(_success("valid"))
            allowed = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(allowed_client),
                fingerprint_provider=lambda: RAW_DEVICE,
            )
            blocked = enforce_license_before_scan(
                env=_env(temp_dir),
                client_factory=FakeClientFactory(FakeClient(LicenseApiResult(False, error="revoked"))),
                fingerprint_provider=lambda: RAW_DEVICE,
            )

        self.assertTrue(allowed.allowed)
        self.assertFalse(blocked.allowed)
        self.assertFalse(is_license_gate_verified())


if __name__ == "__main__":
    unittest.main()
