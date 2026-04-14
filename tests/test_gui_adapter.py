import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sentinelhunter.gui.adapter import LicenseIssueOptions, ScanOptions, SentinelCliAdapter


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


if __name__ == "__main__":
    unittest.main()
