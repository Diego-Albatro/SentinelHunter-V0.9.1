import unittest

import requests

from core.license_api_client import LicenseApiClient, sign_response_payload


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeSession:
    def __init__(self, response=None, exc=None):
        self.response = response
        self.exc = exc
        self.calls = []

    def post(self, url, json=None, headers=None, timeout=None):
        self.calls.append({"url": url, "json": json, "headers": headers, "timeout": timeout})
        if self.exc:
            raise self.exc
        return self.response


def _signed(payload, secret="response-secret"):
    signed = dict(payload)
    signed["signature"] = sign_response_payload(signed, secret)
    return signed


class LicenseApiClientTests(unittest.TestCase):
    def test_valid_signed_verify_allows_result(self):
        session = FakeSession(FakeResponse(_signed({
            "ok": True,
            "status": "valid",
            "license_status": "active",
            "device_status": "active",
            "server_time": "2026-01-01T00:00:00Z",
        })))
        client = LicenseApiClient("https://license.example", response_secret="response-secret", session=session)

        result = client.verify(license_key="SH-SECRET-KEY", device_fingerprint="device-fingerprint")

        self.assertTrue(result.ok)
        self.assertEqual(result.status, "valid")
        self.assertEqual(session.calls[0]["url"], "https://license.example/api/license/verify.php")
        self.assertEqual(session.calls[0]["timeout"], 8.0)

    def test_invalid_signature_blocks_result(self):
        payload = {
            "ok": True,
            "status": "valid",
            "server_time": "2026-01-01T00:00:00Z",
            "signature": "bad",
        }
        client = LicenseApiClient(
            "https://license.example",
            response_secret="response-secret",
            session=FakeSession(FakeResponse(payload)),
        )

        result = client.verify(license_key="SH-SECRET-KEY", device_fingerprint="device-fingerprint")

        self.assertFalse(result.ok)
        self.assertEqual(result.error, "invalid_signature")

    def test_missing_response_secret_fails_closed_without_local_override(self):
        client = LicenseApiClient(
            "https://license.example",
            response_secret="",
            session=FakeSession(FakeResponse({"ok": True, "status": "valid"})),
        )

        result = client.verify(license_key="SH-SECRET-KEY", device_fingerprint="device-fingerprint")

        self.assertFalse(result.ok)
        self.assertEqual(result.error, "missing_response_secret")

    def test_unsigned_response_can_be_allowed_for_explicit_local_tests(self):
        client = LicenseApiClient(
            "http://127.0.0.1:8000",
            response_secret="",
            allow_unsigned_local=True,
            session=FakeSession(FakeResponse({"ok": True, "status": "valid"})),
        )

        result = client.verify(license_key="SH-SECRET-KEY", device_fingerprint="device-fingerprint")

        self.assertTrue(result.ok)
        self.assertEqual(result.status, "valid")

    def test_api_unavailable_uses_safe_error_without_raw_values(self):
        raw_key = "SH-RAW-SECRET-KEY"
        raw_device = "raw-device-value"
        client = LicenseApiClient(
            "https://license.example",
            response_secret="response-secret",
            session=FakeSession(exc=requests.RequestException("network down")),
        )

        result = client.verify(license_key=raw_key, device_fingerprint=raw_device)

        rendered = f"{result.error} {result.message}"
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "api_unavailable")
        self.assertNotIn(raw_key, rendered)
        self.assertNotIn(raw_device, rendered)


if __name__ == "__main__":
    unittest.main()
