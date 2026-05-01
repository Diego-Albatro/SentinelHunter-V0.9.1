import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts.phase6_release_smoke_check import run_release_smoke_check, main
from tools.check_release_license_config import (
    API_BASE_URL_ENV,
    ALLOW_UNSIGNED_ENV,
    BYPASS_ENV,
    LICENSE_KEY_ENV,
    RESPONSE_SECRET_ENV,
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


class Phase6ReleaseSmokeCheckTests(unittest.TestCase):
    def test_release_smoke_script_passes_with_safe_production_env(self):
        result = run_release_smoke_check(env=_production_env(), mode="production")

        self.assertTrue(result.ok, "\n".join(result.messages))
        self.assertIn("Phase 6 release smoke check passed", "\n".join(result.messages))

    def test_release_smoke_script_fails_with_localhost_production_api_url(self):
        result = run_release_smoke_check(
            env=_production_env({API_BASE_URL_ENV: "http://127.0.0.1:8000"}),
            mode="production",
        )

        self.assertFalse(result.ok)
        self.assertIn("localhost", "\n".join(result.messages).lower())

    def test_release_smoke_script_fails_with_local_dev_bypass(self):
        result = run_release_smoke_check(
            env=_production_env({BYPASS_ENV: "local-dev"}),
            mode="production",
        )

        self.assertFalse(result.ok)
        self.assertIn(BYPASS_ENV, "\n".join(result.messages))

    def test_release_smoke_script_fails_with_unsigned_local_mode(self):
        result = run_release_smoke_check(
            env=_production_env({ALLOW_UNSIGNED_ENV: "1"}),
            mode="production",
        )

        self.assertFalse(result.ok)
        self.assertIn(ALLOW_UNSIGNED_ENV, "\n".join(result.messages))

    def test_release_smoke_script_fails_if_packaging_env_includes_license_key(self):
        result = run_release_smoke_check(
            env=_production_env({LICENSE_KEY_ENV: RAW_LICENSE_KEY}),
            mode="production",
        )

        rendered = "\n".join(result.messages)
        self.assertFalse(result.ok)
        self.assertIn(LICENSE_KEY_ENV, rendered)
        self.assertNotIn(RAW_LICENSE_KEY, rendered)

    def test_release_smoke_script_output_masks_secrets(self):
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

    def test_release_smoke_script_local_mode_permits_localhost_only_when_explicit(self):
        env = {
            API_BASE_URL_ENV: "http://127.0.0.1:8000",
            ALLOW_UNSIGNED_ENV: "1",
            BYPASS_ENV: "local-dev",
        }

        production = run_release_smoke_check(env=env, mode="production")
        local = run_release_smoke_check(env=env, mode="local")

        self.assertFalse(production.ok)
        self.assertTrue(local.ok, "\n".join(local.messages))

    def test_runbook_contains_required_release_phrases(self):
        runbook = Path("docs/license_release_runbook.md").read_text(encoding="utf-8").lower()
        for phrase in (
            "php 8.2",
            "https",
            "license portal",
            "sentinelhunter_license_api_base_url",
            "sentinelhunter_license_response_secret",
            "no localhost",
            "local-dev",
            "unsigned local",
            "offline grace",
            "hmac",
            "asymmetric",
            "raw license keys",
            "raw hardware id",
        ):
            self.assertIn(phrase, runbook)


if __name__ == "__main__":
    unittest.main()
