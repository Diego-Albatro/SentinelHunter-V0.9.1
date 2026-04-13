import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core import cli_gui
from core.request_engine import RequestEngine
from core.scan_controller import ScanController
from core.scanner import (
    apply_bounty_mode_overrides,
    apply_engagement_preset,
    apply_scan_config,
    validate_bounty_scope,
)
from core.reporting.delivery_bundle import create_delivery_bundle
from core.reporting.report_writer import write_html_report, write_json_report


def _args(**overrides):
    values = {
        "url": None,
        "engagement_preset": None,
        "mode": None,
        "crawl": False,
        "no_crawl": False,
        "max_urls": None,
        "features": None,
        "report": False,
        "report_formats": None,
        "delivery_bundle": False,
        "bundle_dir": "delivery_bundles",
        "real_target_safe": False,
        "bounty_mode": False,
        "bounty_header": None,
        "bounty_scope": None,
        "bounty_max_rps": None,
        "out_dir": "reports",
        "auth_header": None,
        "auth_cookie": None,
        "auth_label": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _validated_bounty_finding():
    url = "https://api.example.com/v1/users?id=2"
    return {
        "type": "auth_diff",
        "vuln_type": "auth_diff",
        "url": url,
        "affected_url": url,
        "parameter": "id",
        "title": "Broken Object Level Authorization (BOLA)",
        "severity": "High",
        "request_example": "GET https://api.example.com/v1/users?id=2\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret",
        "evidence": {
            "tested_value": "2",
            "status_user_a": 200,
            "status_user_b": 200,
            "user_a_length": 7000,
            "user_b_length": 300,
            "length_delta": 6700,
            "similarity": 0.0429,
            "validation_status": "validated",
            "validation_reason": "cross_user_protected_content_delta",
            "reportability": "client_reportable",
            "auth_context_validation": "multi_context_auth_observed",
        },
    }


class BountyModeTests(unittest.TestCase):
    def test_bounty_mode_activation_by_preset_and_config(self):
        args = _args()
        apply_engagement_preset(args, "bounty-safe")
        apply_bounty_mode_overrides(args)

        self.assertTrue(args.bounty_mode)
        self.assertTrue(args.real_target_safe)
        self.assertEqual(args.mode, "quick")
        self.assertTrue(args.no_crawl)
        self.assertEqual(args.max_urls, 1)
        self.assertEqual(args.bounty_max_rps, 3.0)

        configured = _args()
        apply_scan_config(
            configured,
            {
                "target": "https://api.example.com/v1/users/123",
                "bounty_mode": True,
                "bounty_header": "X-HackerOne-Research: researcher",
                "bounty_scope": ["api.example.com"],
                "bounty_max_rps": 10,
            },
            Path("configs/bounty_mode.example.json"),
        )
        apply_bounty_mode_overrides(configured)

        self.assertTrue(configured.bounty_mode)
        self.assertEqual(configured.bounty_header, ["X-HackerOne-Research: researcher"])
        self.assertEqual(configured.bounty_scope, ["api.example.com"])
        self.assertEqual(configured.bounty_max_rps, 3.0)

    def test_bounty_scope_accepts_exact_wildcard_and_approved_root(self):
        self.assertTrue(validate_bounty_scope("https://api.example.com/v1/users/123", ["api.example.com"])[0])
        self.assertTrue(validate_bounty_scope("https://auth.example.com/oauth/profile", ["*.example.com"])[0])
        self.assertTrue(validate_bounty_scope("https://api.example.com/v1/users/123", ["https://api.example.com/v1"])[0])
        self.assertFalse(validate_bounty_scope("https://evil.example.net/v1/users/123", ["api.example.com"])[0])

    def test_researcher_header_is_applied_and_survives_clone(self):
        controller = ScanController(
            target="https://api.example.com/v1/users/123",
            controlled_execution=True,
            bounty_mode=True,
            extra_headers={"X-HackerOne-Research": "researcher"},
        )
        engine = RequestEngine(requests_per_second=3)
        controller._apply_auth_context(engine)

        self.assertEqual(engine.session.headers.get("X-HackerOne-Research"), "researcher")
        clone = engine.clone()
        self.assertEqual(clone.session.headers.get("X-HackerOne-Research"), "researcher")

    def test_bounty_report_generates_sanitized_poc_fields(self):
        execution_context = {
            "bounty_mode": True,
            "researcher_header_configured": True,
            "request_rate_limit_rps": 3.0,
            "targeting": "exact endpoint only",
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="bounty-poc",
                target="https://api.example.com/v1/users?id=2",
                mode="quick",
                findings=[_validated_bounty_finding()],
                execution_context=execution_context,
            )
            html_path = write_html_report(
                out_dir=temp_dir,
                scan_id="bounty-poc",
                target="https://api.example.com/v1/users?id=2",
                mode="quick",
                findings=[_validated_bounty_finding()],
                execution_context=execution_context,
            )
            bundle_info = create_delivery_bundle(
                bundle_dir=Path(temp_dir) / "bundles",
                scan_id="bounty-poc",
                target="https://api.example.com/v1/users?id=2",
                mode="quick",
                report_paths={"json": json_path, "html": html_path},
                preset="bounty-safe",
                safe_mode=True,
                crawl_enabled=False,
                execution_context=execution_context,
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_text = Path(html_path).read_text(encoding="utf-8")
            bundle_metadata = json.loads(
                (Path(bundle_info["bundle_path"]) / "run_metadata" / "metadata.json").read_text(encoding="utf-8")
            )

        finding = payload["findings"][0]
        serialized = json.dumps(payload)
        self.assertTrue(payload["execution_context"]["bounty_mode"])
        self.assertTrue(bundle_metadata["execution_context"]["bounty_mode"])
        self.assertTrue(bundle_metadata["bounty_mode"])
        self.assertEqual(finding["bounty_poc"]["submission_mode"], "bounty")
        self.assertIn("curl -i -X GET", finding["curl_replay_example"])
        self.assertIn("<USER_A_TOKEN>", finding["curl_replay_example"])
        self.assertNotIn("eyJhbGci", serialized)
        self.assertIn("Bounty Mode", html_text)

    def test_interactive_bounty_workflow_applies_compatible_defaults(self):
        with patch.object(cli_gui.console, "input", return_value="https://api.example.com/v1/users/123"), \
             patch.object(
                 cli_gui.Prompt,
                 "ask",
                 side_effect=["8", "X-HackerOne-Research: researcher", "api.example.com", "y"],
             ):
            args = cli_gui.launch_scan_wizard()

        self.assertEqual(args.command, "scan")
        self.assertTrue(args.bounty_mode)
        self.assertTrue(args.real_target_safe)
        self.assertEqual(args.mode, "quick")
        self.assertTrue(args.no_crawl)
        self.assertEqual(args.max_urls, 1)
        self.assertEqual(args.bounty_header, ["X-HackerOne-Research: researcher"])
        self.assertEqual(args.bounty_scope, ["api.example.com"])

    def test_interactive_bounty_root_target_is_blocked_early(self):
        with patch.object(cli_gui.console, "input", return_value="https://example.com/"), \
             patch.object(cli_gui.Prompt, "ask", side_effect=["8"]):
            args = cli_gui.launch_scan_wizard()

        self.assertIsNone(args)


if __name__ == "__main__":
    unittest.main()
