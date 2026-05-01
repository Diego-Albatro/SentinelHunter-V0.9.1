import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from tools.check_release_license_config import (
    API_BASE_URL_ENV,
    ALLOW_UNSIGNED_ENV,
    BYPASS_ENV,
    LICENSE_KEY_ENV,
    RESPONSE_SECRET_ENV,
    check_environment,
    main,
)


SAFE_SECRET = "example_safe_test_secret_for_validation_only_64_chars_minimum"
RAW_LICENSE_KEY = "SH-RAW-SECRET-KEY-DO-NOT-PRINT"


def _production_env(extra=None):
    env = {
        API_BASE_URL_ENV: "https://license.example.com",
        RESPONSE_SECRET_ENV: SAFE_SECRET,
    }
    if extra:
        env.update(extra)
    return env


class ReleaseLicenseConfigTests(unittest.TestCase):
    def test_production_mode_passes_with_https_api_url_and_valid_response_secret(self):
        result = check_environment(_production_env(), mode="production")

        self.assertTrue(result.ok)
        self.assertIn("PASS", "\n".join(result.messages))

    def test_production_mode_fails_with_localhost_api_url(self):
        result = check_environment(
            _production_env({API_BASE_URL_ENV: "http://127.0.0.1:8000"}),
            mode="production",
        )

        self.assertFalse(result.ok)
        self.assertIn("localhost", "\n".join(result.messages).lower())

    def test_production_mode_fails_with_missing_api_url(self):
        env = _production_env()
        env.pop(API_BASE_URL_ENV)

        result = check_environment(env, mode="production")

        self.assertFalse(result.ok)
        self.assertIn(API_BASE_URL_ENV, "\n".join(result.messages))

    def test_production_mode_fails_with_local_dev_bypass(self):
        result = check_environment(
            _production_env({BYPASS_ENV: "local-dev"}),
            mode="production",
        )

        self.assertFalse(result.ok)
        self.assertIn(BYPASS_ENV, "\n".join(result.messages))

    def test_production_mode_fails_with_unsigned_local_mode(self):
        result = check_environment(
            _production_env({ALLOW_UNSIGNED_ENV: "1"}),
            mode="production",
        )

        self.assertFalse(result.ok)
        self.assertIn(ALLOW_UNSIGNED_ENV, "\n".join(result.messages))

    def test_production_mode_fails_if_license_key_is_present_during_packaging(self):
        result = check_environment(
            _production_env({LICENSE_KEY_ENV: RAW_LICENSE_KEY}),
            mode="production",
        )

        rendered = "\n".join(result.messages)
        self.assertFalse(result.ok)
        self.assertIn(LICENSE_KEY_ENV, rendered)
        self.assertNotIn(RAW_LICENSE_KEY, rendered)

    def test_output_does_not_reveal_full_secrets_or_license_keys(self):
        env = _production_env({
            LICENSE_KEY_ENV: RAW_LICENSE_KEY,
            RESPONSE_SECRET_ENV: "response-secret",
        })

        buffer = io.StringIO()
        with patch.dict("os.environ", env, clear=True), redirect_stdout(buffer):
            code = main(["--mode", "production"])

        rendered = buffer.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn(RAW_LICENSE_KEY, rendered)
        self.assertNotIn("response-secret", rendered)

    def test_local_mode_permits_localhost_only_when_explicitly_selected(self):
        local_env = {
            API_BASE_URL_ENV: "http://127.0.0.1:8000",
            ALLOW_UNSIGNED_ENV: "1",
            BYPASS_ENV: "local-dev",
        }

        production = check_environment(local_env, mode="production")
        local = check_environment(local_env, mode="local")

        self.assertFalse(production.ok)
        self.assertTrue(local.ok)


if __name__ == "__main__":
    unittest.main()
