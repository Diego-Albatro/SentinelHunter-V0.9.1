import io
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from core import cli_gui


REPO_ROOT = Path(__file__).resolve().parents[1]


class CliWorkflowTests(unittest.TestCase):
    def test_quick_endpoint_workflow_applies_safe_defaults(self):
        with patch.object(cli_gui.Prompt, "ask", side_effect=["1", "y"]), \
             patch.object(cli_gui.console, "input", return_value="https://api.example.com/v1/users/123"):
            args = cli_gui.launch_scan_wizard(
                default_out_dir="reports",
                supported_feature_groups=["core", "misconfig", "default"],
            )

        self.assertEqual(args.command, "scan")
        self.assertEqual(args.mode, "quick")
        self.assertEqual(args.max_urls, 1)
        self.assertTrue(args.no_crawl)
        self.assertTrue(args.real_target_safe)
        self.assertEqual(args.engagement_preset, "api-endpoint-review")
        self.assertTrue(args.delivery_bundle)
        self.assertEqual(args.review_state, "internal_review")

    def test_client_delivery_workflow_surfaces_product_profile_and_zip_export(self):
        with patch.object(cli_gui.Prompt, "ask", side_effect=["3", "y"]), \
             patch.object(cli_gui.console, "input", return_value="https://api.example.com/v1/accounts/42"):
            args = cli_gui.launch_scan_wizard(
                default_out_dir="reports",
                supported_feature_groups=["core", "misconfig", "default"],
            )

        self.assertEqual(args.command, "scan")
        self.assertEqual(args.product_profile, "client-handoff")
        self.assertEqual(args.engagement_preset, "client-delivery")
        self.assertTrue(args.real_target_safe)
        self.assertTrue(args.export_zip)
        self.assertTrue(args.delivery_bundle)

    def test_bundle_workspace_submenu_routes_to_workspace_inspect(self):
        with patch.object(cli_gui.Prompt, "ask", side_effect=["5", "4", ".sentinelhunter/workspace.zip", "y"]):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "workspace")
        self.assertEqual(args.workspace_command, "inspect")
        self.assertEqual(args.archive, ".sentinelhunter/workspace.zip")

    def test_run_registry_submenu_routes_to_detail(self):
        with patch.object(cli_gui.Prompt, "ask", side_effect=["6", "3", "run-123", ".sentinelhunter/registry.json", "y"]):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "runs")
        self.assertEqual(args.runs_command, "detail")
        self.assertEqual(args.run_id, "run-123")
        self.assertEqual(args.registry_path, ".sentinelhunter/registry.json")

    def test_run_summary_replaces_effective_scan_configuration_wording(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=120)
        config = cli_gui._base_scan_config()
        config.update({
            "workflow_label": "Quick Endpoint Validation",
            "url": "https://api.example.com/v1/users/123",
            "mode": "quick",
            "mode_label": "quick endpoint validation",
            "max_urls": 1,
            "no_crawl": True,
            "real_target_safe": True,
        })

        with patch.object(cli_gui, "console", test_console):
            cli_gui._render_run_summary(config)

        rendered = buffer.getvalue()
        self.assertIn("Run Summary", rendered)
        self.assertNotIn("Effective Scan Configuration", rendered)

    def test_layout_mode_selects_compact_for_narrow_terminal(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=60)

        with patch.object(cli_gui, "console", test_console):
            self.assertTrue(cli_gui._is_compact_layout())

    def test_layout_mode_selects_standard_for_wide_terminal(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=120)

        with patch.object(cli_gui, "console", test_console):
            self.assertFalse(cli_gui._is_compact_layout())

    def test_run_summary_uses_stacked_compact_layout_for_narrow_terminal(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=42)
        config = cli_gui._base_scan_config()
        config.update({
            "workflow_label": "Quick Endpoint Validation",
            "url": "https://api.example.com/v1/accounts/very-long-resource-identifier/path/that/should/wrap?id=1234567890",
            "mode": "quick",
            "mode_label": "quick endpoint validation",
            "max_urls": 1,
            "no_crawl": True,
            "real_target_safe": True,
        })

        with patch.object(cli_gui, "console", test_console):
            cli_gui._render_run_summary(config)

        rendered = buffer.getvalue()
        self.assertIn("Run Summary", rendered)
        self.assertIn("Target:", rendered)
        self.assertIn("very-long-resource", rendered)
        self.assertNotIn("Effective Scan Configuration", rendered)
        self.assertNotIn("╭", rendered)
        self.assertNotIn("│", rendered)

    def test_restriction_notice_uses_compact_layout_for_narrow_terminal(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=44)

        with patch.object(cli_gui, "console", test_console):
            cli_gui._render_real_target_safe_notice(
                "https://example.com/",
                block_reason="Root or bare-domain targets are blocked because real-target-safe mode requires a narrow endpoint.",
            )

        rendered = buffer.getvalue()
        self.assertIn("Real-Target-Safe Restrictions", rendered)
        self.assertIn("quick mode", rendered)
        self.assertIn("Target blocked", rendered)
        self.assertNotIn("╭", rendered)
        self.assertNotIn("│", rendered)

    def test_long_menu_option_wraps_in_narrow_terminal(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=38)

        with patch.object(cli_gui, "console", test_console), \
             patch.object(cli_gui.Prompt, "ask", return_value="q"):
            choice = cli_gui._ask_choice(
                "Bundle Operations",
                [("1", "Inspect a very long delivery bundle path under workspace_exports/client_delivery_package.zip")],
                "Select bundle operation",
            )

        rendered = buffer.getvalue()
        self.assertTrue(cli_gui._is_cancel(choice))
        self.assertIn("Bundle Operations", rendered)
        self.assertIn("workspace_exports", rendered)
        self.assertIn("\n    ", rendered)

    def test_ask_path_reprompts_on_empty_required_input(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=120)

        with patch.object(cli_gui, "console", test_console), \
             patch.object(cli_gui.Prompt, "ask", side_effect=["", "delivery_bundles/run-1"]):
            value = cli_gui._ask_path("Delivery bundle path")

        self.assertEqual(value, "delivery_bundles/run-1")
        self.assertIn("A path is required", buffer.getvalue())

    def test_ask_path_handles_none_prompt_return_without_crashing(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=120)

        with patch.object(cli_gui, "console", test_console), \
             patch.object(cli_gui.Prompt, "ask", side_effect=[None, "workspace_exports/export.zip"]):
            value = cli_gui._ask_path("Workspace archive output")

        self.assertEqual(value, "workspace_exports/export.zip")
        self.assertIn("A path is required", buffer.getvalue())

    def test_ask_path_cancel_with_q_returns_none(self):
        with patch.object(cli_gui.Prompt, "ask", return_value="q"):
            self.assertIsNone(cli_gui._ask_path("Delivery bundle path"))

    def test_ask_path_valid_entry_is_preserved(self):
        with patch.object(cli_gui.Prompt, "ask", return_value="reports/client"):
            self.assertEqual(cli_gui._ask_path("Report output"), "reports/client")

    def test_advanced_safe_mode_blocks_root_target_before_incompatible_prompts(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=120)

        with patch.object(cli_gui, "console", test_console), \
             patch.object(test_console, "input", return_value="https://example.com/"), \
             patch.object(cli_gui.Prompt, "ask", side_effect=["7", "y"]), \
             patch.object(cli_gui, "select_mode", side_effect=AssertionError("mode prompt should not run")), \
             patch.object(cli_gui, "_select_crawl_mode", side_effect=AssertionError("crawl prompt should not run")):
            args = cli_gui.launch_scan_wizard()

        rendered = buffer.getvalue()
        self.assertIsNone(args)
        self.assertIn("Real-Target-Safe Restrictions", rendered)
        self.assertIn("quick mode", rendered)
        self.assertIn("exact target only", rendered)
        self.assertIn("narrow endpoint required", rendered)
        self.assertIn("Target blocked", rendered)

    def test_advanced_safe_mode_endpoint_uses_compatible_flow_only(self):
        with patch.object(cli_gui.console, "input", return_value="https://api.example.com/v1/users/123"), \
             patch.object(cli_gui.Prompt, "ask", side_effect=["7", "y", "y", "1", "reports", "n", "1", "n", "n", "y"]), \
             patch.object(cli_gui, "select_mode", side_effect=AssertionError("mode prompt should not run")), \
             patch.object(cli_gui, "_select_crawl_mode", side_effect=AssertionError("crawl prompt should not run")):
            args = cli_gui.launch_scan_wizard(
                default_out_dir="reports",
                supported_feature_groups=["core", "misconfig", "default"],
            )

        self.assertEqual(args.command, "scan")
        self.assertEqual(args.mode, "quick")
        self.assertEqual(args.max_urls, 1)
        self.assertTrue(args.no_crawl)
        self.assertFalse(args.crawl)
        self.assertTrue(args.real_target_safe)

    def test_advanced_without_safe_mode_preserves_mode_and_crawl_choices(self):
        with patch.object(cli_gui.console, "input", return_value="https://example.com/app"), \
             patch.object(cli_gui.Prompt, "ask", side_effect=["7", "n", "3", "1", "n", "2", "y", "n", "y"]):
            args = cli_gui.launch_scan_wizard(
                default_out_dir="reports",
                supported_feature_groups=["core", "misconfig", "default"],
            )

        self.assertEqual(args.command, "scan")
        self.assertEqual(args.mode, "deep")
        self.assertEqual(args.max_urls, 35)
        self.assertFalse(args.no_crawl)
        self.assertTrue(args.crawl)
        self.assertFalse(args.real_target_safe)
        self.assertEqual(args.features, "core")
        self.assertTrue(args.print_findings)

    def test_broad_root_scan_requires_explicit_confirmation(self):
        buffer = io.StringIO()
        test_console = Console(file=buffer, force_terminal=False, width=120)

        with patch.object(cli_gui, "console", test_console), \
             patch.object(test_console, "input", return_value="https://example.com/"), \
             patch.object(cli_gui.Prompt, "ask", side_effect=["2", "n"]):
            args = cli_gui.launch_scan_wizard()

        rendered = buffer.getvalue()
        self.assertIsNone(args)
        self.assertIn("Broad Scan Confirmation", rendered)
        self.assertIn("authorized to test the full scope", rendered)
        self.assertIn("broader crawling is intended", rendered)
        self.assertIn("controlled endpoint-only validation run", rendered)

    def test_broad_root_scan_can_continue_after_explicit_confirmation(self):
        with patch.object(cli_gui.console, "input", return_value="https://example.com/"), \
             patch.object(cli_gui.Prompt, "ask", side_effect=["2", "y", "y"]):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "scan")
        self.assertEqual(args.mode, "balanced")
        self.assertTrue(args.crawl)
        self.assertFalse(args.no_crawl)
        self.assertFalse(args.real_target_safe)

    def test_advanced_custom_scan_back_returns_to_previous_step(self):
        with patch.object(
            cli_gui.console,
            "input",
            side_effect=["https://example.com/old", "https://example.com/app"],
        ), patch.object(
            cli_gui.Prompt,
            "ask",
            side_effect=["7", "b", "n", "3", "2", "n", "2", "n", "n", "y"],
        ):
            args = cli_gui.launch_scan_wizard(
                default_out_dir="reports",
                supported_feature_groups=["core", "misconfig", "default"],
            )

        self.assertEqual(args.command, "scan")
        self.assertEqual(args.url, "https://example.com/app")
        self.assertEqual(args.mode, "deep")
        self.assertTrue(args.no_crawl)
        self.assertFalse(args.real_target_safe)

    def test_client_delivery_back_preserves_parent_workflow_and_reprompts_target(self):
        with patch.object(
            cli_gui.console,
            "input",
            side_effect=["https://api.example.com/v1/old", "https://api.example.com/v1/accounts/42"],
        ), patch.object(cli_gui.Prompt, "ask", side_effect=["3", "b", "y"]):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "scan")
        self.assertEqual(args.url, "https://api.example.com/v1/accounts/42")
        self.assertEqual(args.engagement_preset, "client-delivery")
        self.assertTrue(args.real_target_safe)

    def test_bundle_workspace_back_returns_to_submenu_not_top_level(self):
        with patch.object(
            cli_gui.Prompt,
            "ask",
            side_effect=["5", "1", "b", "4", ".sentinelhunter/workspace.zip", "y"],
        ):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "workspace")
        self.assertEqual(args.workspace_command, "inspect")
        self.assertEqual(args.archive, ".sentinelhunter/workspace.zip")

    def test_run_registry_back_returns_to_submenu_not_top_level(self):
        with patch.object(
            cli_gui.Prompt,
            "ask",
            side_effect=["6", "3", "b", "8", "configs/product_profiles.json", "y"],
        ):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "runs")
        self.assertEqual(args.runs_command, "profiles")
        self.assertEqual(args.profiles_file, "configs/product_profiles.json")

    def test_first_step_back_returns_to_workflow_selection(self):
        with patch.object(
            cli_gui.console,
            "input",
            side_effect=["b"],
        ), patch.object(
            cli_gui.Prompt,
            "ask",
            side_effect=["1", "6", "8", "configs/product_profiles.json", "y"],
        ):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "runs")
        self.assertEqual(args.runs_command, "profiles")

    def test_q_still_cancels_current_workflow(self):
        with patch.object(cli_gui.Prompt, "ask", side_effect=["5", "q"]):
            self.assertIsNone(cli_gui.launch_scan_wizard())

    def test_non_interactive_cli_help_still_works(self):
        result = subprocess.run(
            [sys.executable, "core/scanner.py", "runs", "profiles", "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )

        self.assertEqual(result.returncode, 0)
        self.assertIn("usage:", result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
