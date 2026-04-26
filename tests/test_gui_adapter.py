import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sentinelhunter.gui.adapter import LicenseIssueOptions, ScanOptions, SentinelCliAdapter, redact_command_for_display


class GuiAdapterTests(unittest.TestCase):
    def test_quick_endpoint_scan_command_uses_safe_report_bundle_defaults(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")
        options = ScanOptions.for_workflow("quick-endpoint")
        options.target = "https://api.example.com/v1/users/123"

        command = adapter.build_scan_command(options)

        self.assertEqual(command[:2], ["sentinelhunter", "scan"])
        self.assertIn("--real-target-safe", command)
        self.assertIn("--no-crawl", command)
        self.assertIn("--delivery-bundle", command)
        self.assertIn("--report-formats", command)
        self.assertIn("json,html", command)
        self.assertIn("--engagement-preset", command)
        self.assertIn("api-endpoint-review", command)

    def test_bounty_workflow_command_includes_scope_header_and_rps_cap(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")
        options = ScanOptions.for_workflow("bounty")
        options.target = "https://api.example.com/v1/orders/123"
        options.bounty_header = "X-HackerOne-Research: tester"
        options.bounty_scope = "api.example.com,*.example.com"

        command = adapter.build_scan_command(options)

        self.assertIn("--bounty-mode", command)
        self.assertIn("--bounty-header", command)
        self.assertIn("X-HackerOne-Research: tester", command)
        self.assertEqual(command.count("--bounty-scope"), 2)
        self.assertIn("--bounty-max-rps", command)
        self.assertIn("3.0", command)

    def test_bola_workflow_uses_balanced_bundle_defaults(self):
        options = ScanOptions.for_workflow("bola-idor")

        self.assertEqual(options.mode, "balanced")
        self.assertEqual(options.max_urls, 8)
        self.assertFalse(options.no_crawl)
        self.assertTrue(options.report)
        self.assertTrue(options.delivery_bundle)
        self.assertEqual(options.engagement_preset, "auth-validation")

    def test_multi_context_cookies_emit_existing_cli_flags(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")
        options = ScanOptions.for_workflow("bola-idor")
        options.target = "https://target.example/account"
        options.auth_cookie = "Cookie: legacy=single"
        options.auth_header = "Authorization: Bearer legacy"
        options.user_a_cookie = "Cookie: session=A123; csrf=A"
        options.user_b_cookie = "Cookie: session=B456; csrf=B"

        command = adapter.build_scan_command(options)

        self.assertIn("--auth-cookie", command)
        self.assertIn("Cookie: legacy=single", command)
        self.assertIn("--user-a-cookie", command)
        self.assertIn("Cookie: session=A123; csrf=A", command)
        self.assertIn("--user-b-cookie", command)
        self.assertIn("Cookie: session=B456; csrf=B", command)

    def test_redacted_display_hides_auth_values_without_mutating_command(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")
        options = ScanOptions.for_workflow("bola-idor")
        options.target = "https://target.example/account"
        options.auth_cookie = "Cookie: legacy=single"
        options.auth_header = "Authorization: Bearer legacy"
        options.user_a_cookie = "Cookie: session=A123; csrf=A"
        options.user_b_cookie = "Cookie: session=B456; csrf=B"

        command = adapter.build_scan_command(options)
        rendered = redact_command_for_display(command)

        self.assertIn("Cookie: session=A123; csrf=A", command)
        self.assertIn("Cookie: session=B456; csrf=B", command)
        self.assertIn("--auth-cookie <REDACTED>", rendered)
        self.assertIn("--auth-header <REDACTED>", rendered)
        self.assertIn("--user-a-cookie <REDACTED>", rendered)
        self.assertIn("--user-b-cookie <REDACTED>", rendered)
        self.assertNotIn("legacy=single", rendered)
        self.assertNotIn("Bearer legacy", rendered)
        self.assertNotIn("session=A123", rendered)
        self.assertNotIn("session=B456", rendered)
        self.assertIn("https://target.example/account", rendered)

    def test_license_issue_commands_cover_tester_dev_and_paid(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")

        tester = adapter.build_license_issue_command(
            LicenseIssueOptions(command="issue-tester", name="Private Tester", duration="14d", plain=True)
        )
        dev = adapter.build_license_issue_command(
            LicenseIssueOptions(command="issue-dev", name="Local Test", tier="pro", duration="30d")
        )
        paid = adapter.build_license_issue_command(
            LicenseIssueOptions(command="issue-paid", name="Example Customer", tier="enterprise", duration="365d")
        )

        self.assertIn("issue-tester", tester)
        self.assertIn("--tester", tester)
        self.assertIn("--plain", tester)
        self.assertIn("issue-dev", dev)
        self.assertIn("--customer", dev)
        self.assertIn("issue-paid", paid)
        self.assertIn("enterprise", paid)

    def test_bundle_runs_and_workspace_commands_are_routed_to_cli(self):
        adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=".")

        self.assertEqual(
            adapter.build_bundle_inspect_command("bundle-dir"),
            ["sentinelhunter", "bundle", "inspect", "bundle-dir"],
        )
        self.assertIn("list", adapter.build_runs_list_command(registry_path="registry.json"))
        self.assertEqual(
            adapter.build_workspace_inspect_command("workspace.zip"),
            ["sentinelhunter", "workspace", "inspect", "workspace.zip"],
        )
        export_command = adapter.build_workspace_export_command(
            "workspace.zip",
            registry_path="registry.json",
            filters={"run_ids": ["run-1"], "preset": "client-delivery"},
        )
        self.assertIn("--run-id", export_command)
        self.assertIn("run-1", export_command)
        self.assertIn("--preset", export_command)

    def test_command_stream_captures_process_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            adapter = SentinelCliAdapter(cli_command=[sys.executable], cwd=temp_dir)
            command = adapter.command_line(["-c", "print('gui-stream-ok')"])

            output = list(adapter.stream(command))

        self.assertIn("gui-stream-ok", output)
        self.assertTrue(output[-1].endswith("code 0]"))

    def test_latest_reports_returns_newest_json_and_html(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            report_dir = Path(temp_dir) / "reports"
            report_dir.mkdir()
            old_json = report_dir / "old.json"
            new_json = report_dir / "new.json"
            html_report = report_dir / "report.html"
            old_json.write_text("{}", encoding="utf-8")
            new_json.write_text("{}", encoding="utf-8")
            html_report.write_text("<html></html>", encoding="utf-8")
            os.utime(old_json, (1, 1))
            os.utime(new_json, (2, 2))
            os.utime(html_report, (3, 3))

            adapter = SentinelCliAdapter(cli_command=["sentinelhunter"], cwd=temp_dir)
            latest = adapter.latest_reports()

        self.assertEqual(Path(latest["json"]).name, "new.json")
        self.assertEqual(Path(latest["html"]).name, "report.html")

    def test_gui_cli_backend_switch_preserves_cli_command_access(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            env = dict(os.environ)
            env["APPDATA"] = str(Path(temp_dir) / "appdata")
            completed = subprocess.run(
                [sys.executable, "-m", "sentinelhunter.gui", "--cli-backend", "license", "status"],
                cwd=Path(__file__).resolve().parents[1],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )

        self.assertEqual(completed.returncode, 0)
        self.assertIn("License Status", completed.stdout)

    def test_desktop_window_layout_has_stable_resizable_regions_when_qt_available(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PySide6.QtCore import QSettings, Qt
            from PySide6.QtWidgets import QApplication, QFrame, QLabel, QScrollArea, QSplitter, QTabWidget, QTableWidget
            from sentinelhunter.gui.app import SETTINGS_APP, SETTINGS_ORG, THEME_SETTING_KEY, SentinelHunterWindow
        except ModuleNotFoundError as exc:
            self.skipTest(f"PySide6 not installed: {exc}")

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as temp_dir:
            adapter = SentinelCliAdapter(
                cli_command=[sys.executable, "-c", "print('gui-layout-ok')"],
                cwd=temp_dir,
            )
            window = SentinelHunterWindow(adapter=adapter)
            self.addCleanup(window.deleteLater)
            self.addCleanup(window.close)
            window.show()
            app.processEvents()

            self.assertGreaterEqual(window.minimumWidth(), 1080)
            self.assertGreaterEqual(window.nav.minimumWidth(), 274)
            self.assertLessEqual(window.nav.maximumWidth(), 304)
            self.assertEqual(window.stack.count(), 8)
            self.assertIsNotNone(window.findChild(QSplitter, "MainHorizontalSplitter"))
            self.assertIsNotNone(window.findChild(QSplitter, "MainVerticalSplitter"))
            self.assertIsNotNone(window.findChild(QFrame, "HeroPanel"))
            self.assertIsNotNone(window.findChild(QFrame, "EmptyState"))
            self.assertGreaterEqual(len(window.findChildren(QLabel, "StatusBadge")), 4)
            self.assertTrue(window.nav.hasMouseTracking())
            self.assertEqual(window.nav.horizontalScrollBarPolicy(), Qt.ScrollBarAlwaysOff)
            self.assertGreaterEqual(len(window.findChildren(QTabWidget, "SectionTabs")), 2)
            self.assertTrue(all(table.hasMouseTracking() for table in window.findChildren(QTableWidget)))
            stylesheet = window.styleSheet()
            for selector in (
                "QListWidget::item:hover",
                "QPushButton:pressed",
                "QLineEdit:focus",
                "QTableWidget::item:hover",
                "QCheckBox::indicator:checked",
                "#HeroPanel",
                "#EmptyState",
                "#StatusBadge",
            ):
                self.assertIn(selector, stylesheet)

            for row in range(window.stack.count()):
                window.nav.setCurrentRow(row)
                app.processEvents()
                self.assertEqual(window.stack.currentIndex(), row)

            for width, height in ((1440, 900), (1180, 760), (1080, 720)):
                window.resize(width, height)
                app.processEvents()
                self.assertGreaterEqual(window.stack.width(), 700)
                self.assertGreaterEqual(window.log_output.height(), 110)
                for scroll in window.findChildren(QScrollArea, "PageScroll"):
                    self.assertEqual(scroll.horizontalScrollBarPolicy(), Qt.ScrollBarAlwaysOff)

            self.assertIn("Runtime output", window.log_output.placeholderText())
            self.assertIn("Run summary", window.scan_preview.placeholderText())
            self.assertIn("License status", window.license_output.placeholderText())

    def test_desktop_theme_switching_persists_when_qt_available(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PySide6.QtCore import QSettings
            from PySide6.QtWidgets import QApplication
            from sentinelhunter.gui.app import SETTINGS_APP, SETTINGS_ORG, THEME_SETTING_KEY, SentinelHunterWindow
        except ModuleNotFoundError as exc:
            self.skipTest(f"PySide6 not installed: {exc}")

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as temp_dir:
            QSettings.setDefaultFormat(QSettings.IniFormat)
            QSettings.setPath(QSettings.IniFormat, QSettings.UserScope, temp_dir)
            settings = QSettings(SETTINGS_ORG, SETTINGS_APP)
            settings.clear()
            settings.sync()

            adapter = SentinelCliAdapter(
                cli_command=[sys.executable, "-c", "print('gui-theme-ok')"],
                cwd=temp_dir,
            )
            window = SentinelHunterWindow(adapter=adapter)
            self.addCleanup(window.deleteLater)
            self.addCleanup(window.close)
            window.show()
            app.processEvents()

            self.assertEqual(window.current_theme, "dark")
            self.assertEqual(window.theme_combo.currentData(), "dark")
            self.assertIn("#10151d", window.styleSheet())

            window._set_theme("light")
            app.processEvents()

            self.assertEqual(window.current_theme, "light")
            self.assertEqual(window.theme_combo.currentData(), "light")
            self.assertEqual(settings.value(THEME_SETTING_KEY), "light")
            self.assertIn("#edf2f7", window.styleSheet())

            second_window = SentinelHunterWindow(adapter=adapter)
            self.addCleanup(second_window.deleteLater)
            self.addCleanup(second_window.close)
            second_window.show()
            app.processEvents()

            self.assertEqual(second_window.current_theme, "light")
            self.assertEqual(second_window.theme_combo.currentData(), "light")


if __name__ == "__main__":
    unittest.main()
