import inspect
import unittest

import tools.pilot_readiness_check as pilot_readiness_check


class PilotReadinessCheckTests(unittest.TestCase):
    def test_default_checks_are_defined(self):
        checks = pilot_readiness_check.selected_checks()

        self.assertIn("release_smoke_check", checks)
        self.assertIn("business_logic_dry_run_confirmed", checks)
        self.assertNotIn("local_juiceshop_scan", checks)

    def test_localhost_guard_accepts_localhost(self):
        self.assertTrue(pilot_readiness_check.is_allowed_local_scan_target("http://localhost:3000"))
        self.assertTrue(pilot_readiness_check.is_allowed_local_scan_target("http://127.0.0.1:3000"))

    def test_localhost_guard_rejects_external_hosts(self):
        self.assertFalse(pilot_readiness_check.is_allowed_local_scan_target("https://example.com"))
        with self.assertRaises(ValueError):
            pilot_readiness_check.build_local_juiceshop_scan_command(target_url="https://example.com")

    def test_required_report_fields_list_contains_quality_fields(self):
        fields = set(pilot_readiness_check.REQUIRED_REPORT_FIELDS)

        self.assertIn("discovery_quality", fields)
        self.assertIn("auth_quality", fields)
        self.assertIn("report_confidence", fields)
        self.assertIn("input_quality", fields)
        self.assertIn("business_logic_quality", fields)
        self.assertIn("client_ready_blockers", fields)
        self.assertIn("generated_at_utc", fields)
        self.assertIn("generated_at_local", fields)
        self.assertIn("timezone", fields)

    def test_tool_does_not_reference_gui_or_pyinstaller(self):
        source = inspect.getsource(pilot_readiness_check).lower()

        self.assertNotIn("sentinelhunter/gui", source)
        self.assertNotIn("build_windows_gui", source)
        self.assertNotIn("pyinstaller", source)


if __name__ == "__main__":
    unittest.main()
