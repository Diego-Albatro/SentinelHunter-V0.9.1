import os
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from core.license_manager import LicenseManager


REPO_ROOT = Path(__file__).resolve().parents[1]


class LicenseUxTests(unittest.TestCase):
    def _env_for_license_dir(self, license_root):
        env = os.environ.copy()
        env["APPDATA"] = str(license_root)
        env.pop("SENTINELHUNTER_LICENSE_KEY", None)
        env.pop("XDG_CONFIG_HOME", None)
        return env

    def _run_license(self, args, env):
        return subprocess.run(
            [sys.executable, "-m", "core.scanner", "license", *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_license_status_missing_is_clear_and_actionable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self._run_license(
                ["status"],
                self._env_for_license_dir(Path(temp_dir)),
            )

        self.assertEqual(result.returncode, 0)
        self.assertIn("License Status", result.stdout)
        self.assertIn("MISSING", result.stdout)
        self.assertIn("Tester (no license found)", result.stdout)
        self.assertIn("Module access", result.stdout)
        self.assertIn("Scan blocked until license activation", result.stdout)
        self.assertIn("sentinelhunter license activate <key>", result.stdout)

    def test_license_activate_invalid_key_is_clear(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self._run_license(
                ["activate", "not-a-valid-sentinelhunter-key"],
                self._env_for_license_dir(Path(temp_dir)),
            )

        self.assertEqual(result.returncode, 1)
        self.assertIn("License Activation Failed", result.stdout)
        self.assertIn("INVALID", result.stdout)
        self.assertIn("Check the key", result.stdout)

    def test_license_activate_valid_dev_key_shows_tier_and_expiry(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            issued = self._run_license(
                ["issue-dev", "--customer", "UX Tester", "--tier", "pro", "--days-valid", "7", "--plain"],
                env,
            )
            self.assertEqual(issued.returncode, 0)
            key = issued.stdout.strip()
            self.assertTrue(key.startswith("SHLK1."))

            activated = self._run_license(["activate", key], env)
            self.assertEqual(activated.returncode, 0)
            self.assertIn("License Activated", activated.stdout)
            self.assertIn("DEV", activated.stdout)
            self.assertIn("PRO", activated.stdout)
            self.assertIn("Expires", activated.stdout)

            status = self._run_license(["status"], env)
            self.assertEqual(status.returncode, 0)
            self.assertIn("DEV", status.stdout)
            self.assertIn("Development/Test", status.stdout)
            self.assertIn("Full optional module set", status.stdout)

    def test_issue_dev_output_is_structured_and_backward_compatible(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            output_path = Path(temp_dir) / "dev-license.json"
            issued = self._run_license(
                [
                    "issue-dev",
                    "--customer", "Internal Validator",
                    "--tier", "pro",
                    "--days-valid", "30",
                    "--output", str(output_path),
                ],
                env,
            )

            self.assertEqual(issued.returncode, 0)
            self.assertIn("Development Test License", issued.stdout)
            self.assertIn("License type", issued.stdout)
            self.assertIn("Development Test", issued.stdout)
            self.assertIn("Internal Validator", issued.stdout)
            self.assertIn("Issued", issued.stdout)
            self.assertIn("Expires", issued.stdout)
            self.assertIn("Full Key: SHLK1.", issued.stdout)
            self.assertTrue(output_path.exists())

    def test_issue_dev_plain_output_remains_script_friendly(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            issued = self._run_license(
                ["issue-dev", "--customer", "Plain Dev", "--tier", "pro", "--days-valid", "7", "--plain"],
                self._env_for_license_dir(Path(temp_dir)),
            )

        self.assertEqual(issued.returncode, 0)
        self.assertTrue(issued.stdout.strip().startswith("SHLK1."))
        self.assertNotIn("SentinelHunter v", issued.stdout)

    def test_issue_dev_plain_can_still_save_metadata(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "plain-dev-license.json"
            issued = self._run_license(
                [
                    "issue-dev",
                    "--customer", "Plain Dev",
                    "--tier", "pro",
                    "--duration", "30d",
                    "--plain",
                    "--output", str(output_path),
                ],
                self._env_for_license_dir(Path(temp_dir)),
            )

            self.assertEqual(issued.returncode, 0)
            self.assertTrue(issued.stdout.strip().startswith("SHLK1."))
            self.assertTrue(output_path.exists())

    def test_license_issue_tester_activate_and_status_are_clear(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            issued = self._run_license(
                ["issue-tester", "--tester", "Private Beta Tester", "--days-valid", "14", "--plain"],
                env,
            )
            self.assertEqual(issued.returncode, 0)
            key = issued.stdout.strip()

            activated = self._run_license(["activate", key], env)
            self.assertEqual(activated.returncode, 0)
            self.assertIn("License Activated", activated.stdout)
            self.assertIn("VALID", activated.stdout)
            self.assertIn("Mode            Tester", activated.stdout)
            self.assertIn("TESTER", activated.stdout)

            status = self._run_license(["status"], env)
            self.assertEqual(status.returncode, 0)
            self.assertIn("VALID", status.stdout)
            self.assertIn("Mode            Tester", status.stdout)
            self.assertIn("TESTER", status.stdout)
            self.assertIn("Core + selected safe modules", status.stdout)

    def test_issue_tester_output_supports_duration_alias_and_json_export(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            output_path = Path(temp_dir) / "tester-license.json"
            issued = self._run_license(
                [
                    "issue-tester",
                    "--tester", "Private Beta Tester",
                    "--duration", "14d",
                    "--output", str(output_path),
                ],
                env,
            )

            self.assertEqual(issued.returncode, 0)
            self.assertIn("Tester License", issued.stdout)
            self.assertIn("License type", issued.stdout)
            self.assertIn("Tester", issued.stdout)
            self.assertIn("Private Beta Tester", issued.stdout)
            self.assertIn("Issued", issued.stdout)
            self.assertIn("Expires", issued.stdout)
            self.assertIn("Full Key: SHLK1.", issued.stdout)
            self.assertTrue(output_path.exists())

            payload = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["license_type"], "Tester")
            self.assertEqual(payload["tier"], "tester")
            self.assertEqual(payload["name"], "Private Beta Tester")
            self.assertTrue(payload["key"].startswith("SHLK1."))

    def test_issue_tester_invalid_duration_is_actionable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self._run_license(
                ["issue-tester", "--tester", "Private Beta Tester", "--duration", "0d"],
                self._env_for_license_dir(Path(temp_dir)),
            )

        self.assertEqual(result.returncode, 1)
        self.assertIn("Duration must be a positive duration", result.stdout)

    def test_issue_paid_output_supports_private_customer_delivery(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            output_path = Path(temp_dir) / "paid-license.json"
            issued = self._run_license(
                [
                    "issue-paid",
                    "--customer", "Example Customer",
                    "--tier", "private",
                    "--duration", "365d",
                    "--output", str(output_path),
                ],
                env,
            )

            self.assertEqual(issued.returncode, 0)
            self.assertIn("Paid/Private License", issued.stdout)
            self.assertIn("License type", issued.stdout)
            self.assertIn("Paid/Private", issued.stdout)
            self.assertIn("Example Customer", issued.stdout)
            self.assertIn("PRIVATE", issued.stdout)
            self.assertIn("Full Key: SHLK1.", issued.stdout)
            self.assertTrue(output_path.exists())

            payload = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["license_type"], "Paid/Private")
            self.assertEqual(payload["tier"], "private")
            self.assertEqual(payload["name"], "Example Customer")
            self.assertTrue(str(payload["license_id"]).startswith("PRIV-"))
            self.assertTrue(payload["key"].startswith("SHLK1."))

    def test_issue_paid_plain_output_remains_script_friendly(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            issued = self._run_license(
                [
                    "issue-paid",
                    "--customer", "Plain Customer",
                    "--tier", "commercial",
                    "--duration", "90d",
                    "--plain",
                ],
                self._env_for_license_dir(Path(temp_dir)),
            )

        self.assertEqual(issued.returncode, 0)
        self.assertTrue(issued.stdout.strip().startswith("SHLK1."))
        self.assertNotIn("Paid/Private License", issued.stdout)

    def test_paid_private_key_activates_as_licensed_full_access(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            issued = self._run_license(
                [
                    "issue-paid",
                    "--customer", "Paid Customer",
                    "--tier", "enterprise",
                    "--duration", "365d",
                    "--plain",
                ],
                env,
            )
            self.assertEqual(issued.returncode, 0)
            key = issued.stdout.strip()

            activated = self._run_license(["activate", key], env)
            self.assertEqual(activated.returncode, 0)
            self.assertIn("VALID", activated.stdout)
            self.assertIn("Mode            Licensed", activated.stdout)
            self.assertIn("ENTERPRISE", activated.stdout)
            self.assertIn("Full optional module set", activated.stdout)

            env[LicenseManager.ENV_VAR] = key
            status = LicenseManager(env=env).get_status()
            context = LicenseManager(env=env).get_license_context(status)

        self.assertEqual(status.state, "valid")
        self.assertEqual(status.tier, "enterprise")
        self.assertEqual(context["license_mode"], "licensed")
        self.assertEqual(context["license_tier"], "enterprise")
        self.assertEqual(context["license_id"], "ENT-****")
        self.assertTrue(LicenseManager(env=env).is_paid())

    def test_license_manager_duration_alias_sets_expected_expiry(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            manager = LicenseManager(env=self._env_for_license_dir(Path(temp_dir)))
            _, payload = manager.issue_tester_key(tester="Duration Tester", days_valid="14d")

            issued_at = manager._parse_timestamp(payload["issued_at"])
            expires_at = manager._parse_timestamp(payload["expires_at"])

        self.assertEqual((expires_at - issued_at).days, 14)

    def test_license_manager_short_duration_aliases_set_expected_expiry(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            manager = LicenseManager(env=self._env_for_license_dir(Path(temp_dir)))
            _, five_minute_payload = manager.issue_tester_key(
                tester="Short Duration Tester",
                days_valid="5m",
            )
            _, two_hour_payload = manager.issue_development_key(
                customer="Short Duration Dev",
                tier="pro",
                days_valid="2h",
            )
            _, one_day_payload = manager.issue_paid_key(
                customer="Short Duration Paid",
                tier="private",
                days_valid="1d",
            )

            five_minute_delta = (
                manager._parse_timestamp(five_minute_payload["expires_at"])
                - manager._parse_timestamp(five_minute_payload["issued_at"])
            )
            two_hour_delta = (
                manager._parse_timestamp(two_hour_payload["expires_at"])
                - manager._parse_timestamp(two_hour_payload["issued_at"])
            )
            one_day_delta = (
                manager._parse_timestamp(one_day_payload["expires_at"])
                - manager._parse_timestamp(one_day_payload["issued_at"])
            )

        self.assertEqual(five_minute_delta, timedelta(minutes=5))
        self.assertEqual(two_hour_delta, timedelta(hours=2))
        self.assertEqual(one_day_delta, timedelta(days=1))

    def test_issue_tester_accepts_five_minute_duration_and_activates(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            issued = self._run_license(
                ["issue-tester", "--tester", "Five Minute Tester", "--duration", "5m", "--plain"],
                env,
            )
            self.assertEqual(issued.returncode, 0)
            key = issued.stdout.strip()

            activated = self._run_license(["activate", key], env)
            self.assertEqual(activated.returncode, 0)
            self.assertIn("VALID", activated.stdout)
            self.assertIn("Mode            Tester", activated.stdout)

            env[LicenseManager.ENV_VAR] = key
            status = LicenseManager(env=env).get_status()

        self.assertTrue(status.valid)
        self.assertEqual(status.state, "tester")

    def test_tester_license_is_valid_but_not_paid(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            manager = LicenseManager(env=env)
            key, _ = manager.issue_tester_key(tester="Private Beta Tester", days_valid=14)
            env[manager.ENV_VAR] = key

            status = LicenseManager(env=env).get_status()
            is_paid = LicenseManager(env=env).is_paid()

        self.assertTrue(status.valid)
        self.assertEqual(status.state, "tester")
        self.assertEqual(status.tier, "tester")
        self.assertFalse(is_paid)

    def test_tester_module_access_is_limited_but_useful(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            manager = LicenseManager(env=env)
            key, _ = manager.issue_tester_key(tester="Private Beta Tester", days_valid=14)
            env[manager.ENV_VAR] = key

            policy = LicenseManager(env=env).get_module_access_policy()

        self.assertEqual(policy["mode"], "Tester")
        self.assertEqual(policy["module_access"], "Core + selected safe modules")
        self.assertFalse(policy["full_access"])

    def test_license_context_is_sanitized_and_lifecycle_oriented(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            manager = LicenseManager(env=env)
            key, _ = manager.issue_tester_key(tester="Private Beta Tester", days_valid=14)
            env[manager.ENV_VAR] = key

            context = LicenseManager(env=env).get_license_context()

        self.assertEqual(context["license_mode"], "tester")
        self.assertEqual(context["license_tier"], "tester")
        self.assertEqual(context["license_state"], "valid")
        self.assertEqual(context["license_id"], "TEST-****")
        self.assertEqual(context["module_access"], "Core + selected safe modules")
        self.assertNotIn("SHLK1", json.dumps(context))

    def test_dev_module_access_remains_full(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            manager = LicenseManager(env=env)
            key, _ = manager.issue_development_key(customer="Dev Access", tier="pro", days_valid=7)
            env[manager.ENV_VAR] = key

            policy = LicenseManager(env=env).get_module_access_policy()

        self.assertEqual(policy["mode"], "Development/Test")
        self.assertEqual(policy["module_access"], "Full optional module set")
        self.assertTrue(policy["full_access"])

    def test_paid_pro_license_behavior_still_works(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            manager = LicenseManager(env=env)
            issued_at = manager._now()
            expires_at = issued_at + timedelta(days=30)
            key = manager.build_key({
                "product": manager.PRODUCT_NAME,
                "license_id": "PRO-VALID-TEST",
                "tier": "pro",
                "customer": "Paid UX Test",
                "issued_at": manager._format_timestamp(issued_at),
                "expires_at": manager._format_timestamp(expires_at),
            })
            env[manager.ENV_VAR] = key

            status = LicenseManager(env=env).get_status()
            is_paid = LicenseManager(env=env).is_paid()
            policy = LicenseManager(env=env).get_module_access_policy(status)

        self.assertTrue(status.valid)
        self.assertEqual(status.state, "valid")
        self.assertEqual(status.tier, "pro")
        self.assertTrue(is_paid)
        self.assertEqual(policy["module_access"], "Full optional module set")
        self.assertTrue(policy["full_access"])

    def test_missing_license_module_access_is_blocked(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            manager = LicenseManager(env=self._env_for_license_dir(Path(temp_dir)))
            policy = manager.get_module_access_policy()

        self.assertEqual(policy["mode"], "Unlicensed")
        self.assertEqual(policy["module_access"], "Scan blocked until license activation")
        self.assertFalse(policy["full_access"])

    def test_license_manager_normalizes_expired_state(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            manager = LicenseManager(env=env)
            issued_at = manager._now() - timedelta(days=3)
            expires_at = manager._now() - timedelta(days=1)
            key = manager.build_key({
                "product": manager.PRODUCT_NAME,
                "license_id": "PRO-EXPIRED-TEST",
                "tier": "pro",
                "customer": "Expired UX Test",
                "issued_at": manager._format_timestamp(issued_at),
                "expires_at": manager._format_timestamp(expires_at),
            })
            env[manager.ENV_VAR] = key

            status = LicenseManager(env=env).get_status()

        self.assertFalse(status.valid)
        self.assertEqual(status.state, "expired")
        self.assertEqual(status.reason, "expired")

    def test_short_lived_license_normalizes_expired_state(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = self._env_for_license_dir(Path(temp_dir))
            manager = LicenseManager(env=env)
            issued_at = manager._now() - timedelta(minutes=10)
            expires_at = issued_at + timedelta(minutes=5)
            key = manager.build_key({
                "product": manager.PRODUCT_NAME,
                "license_id": "TEST-SHORT-EXPIRED",
                "tier": "tester",
                "customer": "Expired Short Test",
                "issued_at": manager._format_timestamp(issued_at),
                "expires_at": manager._format_timestamp(expires_at),
                "issued_by": "private-tester",
            })
            env[manager.ENV_VAR] = key

            status = LicenseManager(env=env).get_status()

        self.assertFalse(status.valid)
        self.assertEqual(status.state, "expired")
        self.assertEqual(status.reason, "expired")


if __name__ == "__main__":
    unittest.main()
