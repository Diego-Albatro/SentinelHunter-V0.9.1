import unittest

from sentinelhunter.gui.adapter import (
    LicenseCliIssue,
    ScanOptions,
    SentinelCliAdapter,
    classify_license_cli_output,
    gui_command_completion_message,
    redact_command_for_display,
    redact_sensitive_text,
)


RAW_PORTAL_KEY = "SH-ABCD-EFGH-IJKL-MNOP-QRST"
RAW_LEGACY_KEY = "SHLK1.payloadpart.signaturepart"
RAW_RESPONSE_SECRET = "super-sensitive-response-secret-value"


class GuiLicenseUxTests(unittest.TestCase):
    def test_redacts_license_keys_from_command_preview(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")
        command = adapter.build_license_activate_command(RAW_PORTAL_KEY)

        rendered = redact_command_for_display(command)

        self.assertIn("license activate <REDACTED>", rendered)
        self.assertNotIn(RAW_PORTAL_KEY, rendered)

    def test_redacts_legacy_license_key_and_license_env_values(self):
        text = (
            f"SENTINELHUNTER_LICENSE_KEY={RAW_PORTAL_KEY} "
            f"SENTINELHUNTER_LICENSE_RESPONSE_SECRET={RAW_RESPONSE_SECRET} "
            f"legacy={RAW_LEGACY_KEY}"
        )

        rendered = redact_sensitive_text(text, env={
            "SENTINELHUNTER_LICENSE_KEY": RAW_PORTAL_KEY,
            "SENTINELHUNTER_LICENSE_RESPONSE_SECRET": RAW_RESPONSE_SECRET,
        })

        self.assertNotIn(RAW_PORTAL_KEY, rendered)
        self.assertNotIn(RAW_LEGACY_KEY, rendered)
        self.assertNotIn(RAW_RESPONSE_SECRET, rendered)
        self.assertGreaterEqual(rendered.count("<REDACTED>"), 3)

    def test_license_error_classifier_maps_common_cli_gate_messages(self):
        cases = {
            "A SentinelHunter license key is required before scanning.": "missing_license_key",
            "License could not be validated. Scan blocked before execution.": "invalid_license",
            "License is expired. Scan blocked before execution.": "expired",
            "License has been revoked. Scan blocked before execution.": "revoked",
            "License is inactive. Scan blocked before execution.": "inactive",
            "License device limit reached. Scan blocked before execution.": "device_limit_reached",
            "This device activation was reset. Scan blocked before execution.": "device_reset",
            "License service is unavailable. Scan blocked before execution.": "api_unavailable",
            "License API response signature is invalid.": "invalid_signature",
            "Local development license bypass is enabled.": "local_dev_bypass",
        }

        for output, expected_code in cases.items():
            with self.subTest(output=output):
                issue = classify_license_cli_output(output)
                self.assertIsNotNone(issue)
                self.assertEqual(issue.code, expected_code)

    def test_scan_result_handling_treats_license_failure_as_blocked_scan(self):
        issue = LicenseCliIssue(
            "missing_license_key",
            "License Required",
            "A SentinelHunter license key is required before scanning.",
        )

        status = gui_command_completion_message("Scan", 1, issue)

        self.assertIn("Scan blocked by license", status)
        self.assertNotIn("finished with exit code", status)

    def test_successful_scan_completion_message_remains_unchanged(self):
        status = gui_command_completion_message("Scan", 0, None)

        self.assertEqual(status, "Scan finished with exit code 0")

    def test_scan_command_still_shells_out_through_cli_path(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")
        options = ScanOptions.for_workflow("quick-endpoint")
        options.target = "https://api.example.test/v1/users/1"

        command = adapter.build_scan_command(options)

        self.assertEqual(command[:2], ["sentinelhunter", "scan"])
        self.assertIn("--url", command)
        self.assertIn(options.target, command)


if __name__ == "__main__":
    unittest.main()
