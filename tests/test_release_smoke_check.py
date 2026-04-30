import inspect
import unittest

import tools.release_smoke_check as release_smoke_check


class ReleaseSmokeCheckTests(unittest.TestCase):
    def test_release_smoke_check_defines_default_compile_targets(self):
        targets = set(release_smoke_check.DEFAULT_COMPILE_TARGETS)

        self.assertIn("core/report_quality.py", targets)
        self.assertIn("core/api_js_discovery.py", targets)
        self.assertIn("core/access_bypass_validator.py", targets)
        self.assertIn("core/auth_context_preflight.py", targets)
        self.assertIn("core/business_logic/manifest.py", targets)
        self.assertIn("core/business_logic/validator.py", targets)
        self.assertIn("core/business_logic/finding_builder.py", targets)
        self.assertIn("tools/business_logic_dry_run.py", targets)

    def test_release_smoke_check_defines_default_unittest_modules(self):
        modules = set(release_smoke_check.DEFAULT_UNITTEST_MODULES)

        self.assertIn("tests.test_discovery_quality", modules)
        self.assertIn("tests.test_auth_context_preflight", modules)
        self.assertIn("tests.test_access_bypass_validator", modules)
        self.assertIn("tests.test_api_js_discovery", modules)
        self.assertIn("tests.test_business_logic_manifest", modules)
        self.assertIn("tests.test_business_logic_validator", modules)
        self.assertIn("tests.test_business_logic_finding_builder", modules)
        self.assertIn("tests.test_business_logic_dry_run_tool", modules)
        self.assertIn("tests.test_business_logic_templates", modules)
        self.assertIn("tests.test_report_quality", modules)
        self.assertIn("tests.test_report_url_preservation", modules)

    def test_release_smoke_check_rejects_non_local_scan_target_if_function_exists(self):
        self.assertTrue(release_smoke_check.is_allowed_local_scan_target("http://localhost:3000"))
        self.assertTrue(release_smoke_check.is_allowed_local_scan_target("http://127.0.0.1:3000"))
        self.assertFalse(release_smoke_check.is_allowed_local_scan_target("https://example.com"))

    def test_release_smoke_check_has_no_pyinstaller_or_build_side_effect(self):
        source = inspect.getsource(release_smoke_check).lower()
        commands = [
            " ".join(check.command).lower()
            for check in release_smoke_check.selected_checks(
                python_executable="python",
                quick=True,
                include_local_scan=False,
            )
        ]

        self.assertNotIn("pyinstaller", source)
        self.assertFalse(any("pyinstaller" in command for command in commands))
        self.assertFalse(any("build_windows" in command for command in commands))

    def test_release_smoke_check_help_or_main_exists(self):
        self.assertTrue(callable(release_smoke_check.main))
        self.assertTrue(callable(release_smoke_check.build_arg_parser))
        parser = release_smoke_check.build_arg_parser()
        self.assertIsNotNone(parser.format_help())


if __name__ == "__main__":
    unittest.main()
