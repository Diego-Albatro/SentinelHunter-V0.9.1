import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.reporting.delivery_bundle import create_delivery_bundle
from core.reporting.report_writer import write_html_report, write_json_report
from core.scanner import (
    apply_engagement_preset,
    apply_real_target_safe_overrides,
    apply_scan_config,
    resolve_engagement_preset,
)


def _args(**overrides):
    values = {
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
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _validated_auth_finding():
    return {
        "type": "auth_diff",
        "vuln_type": "auth_diff",
        "url": "https://api.example.com/v1/users?id=2&access_token=secret-token",
        "affected_url": "https://api.example.com/v1/users?id=2&access_token=secret-token",
        "parameter": "id",
        "title": "Broken Object Level Authorization (BOLA)",
        "severity": "High",
        "confidence": 0.91,
        "risk_score": 8.5,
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
            "cookie": "session=secret-session",
        },
    }


def _license_execution_context():
    return {
        "license_mode": "tester",
        "license_tier": "tester",
        "license_state": "valid",
        "license_id": "TEST-****",
        "expires_at": "2026-05-01T00:00:00Z",
        "module_access": "Core + selected safe modules",
        "license_key": "SHLK1.secret-license-key",
    }


class Phase8ServicePackagingTests(unittest.TestCase):
    def test_known_preset_resolves_and_invalid_preset_fails_clearly(self):
        name, preset = resolve_engagement_preset("client_delivery")

        self.assertEqual(name, "client-delivery")
        self.assertTrue(preset["real_target_safe"])
        self.assertTrue(preset["delivery_bundle"])

        with self.assertRaisesRegex(ValueError, "Unknown engagement preset"):
            resolve_engagement_preset("does-not-exist")

    def test_safe_preset_preserves_phase6_restrictions(self):
        args = _args(mode="deep")

        apply_engagement_preset(args, "client-delivery")
        self.assertTrue(args.real_target_safe)
        self.assertTrue(args.delivery_bundle)

        apply_real_target_safe_overrides(args)
        self.assertEqual(args.mode, "quick")
        self.assertTrue(args.no_crawl)
        self.assertFalse(args.crawl)
        self.assertEqual(args.max_urls, 1)

    def test_auth_validation_preset_enables_repeatable_bundle_workflow(self):
        args = _args()

        apply_engagement_preset(args, "auth-validation")

        self.assertEqual(args.mode, "balanced")
        self.assertEqual(args.max_urls, 20)
        self.assertEqual(args.report_formats, "json,html")
        self.assertTrue(args.delivery_bundle)
        self.assertFalse(args.real_target_safe)

    def test_config_maps_preset_and_bundle_fields(self):
        args = _args()
        args.url = None
        args.out_dir = "reports"
        args.auth_header = None
        args.auth_cookie = None

        apply_scan_config(
            args,
            {
                "target": "https://api.example.com/v1/users/123",
                "preset": "client-delivery",
                "delivery_bundle": True,
                "bundle_dir": "delivery_bundles/client",
            },
            Path("configs/client_delivery_endpoint.json"),
        )

        self.assertEqual(args.url, "https://api.example.com/v1/users/123")
        self.assertEqual(args.engagement_preset, "client-delivery")
        self.assertTrue(args.delivery_bundle)
        self.assertEqual(args.bundle_dir, "delivery_bundles/client")

    def test_delivery_bundle_contains_expected_structure_and_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            reports_dir = temp_path / "reports"
            bundles_dir = temp_path / "bundles"
            finding = _validated_auth_finding()

            json_path = write_json_report(
                out_dir=reports_dir,
                scan_id="phase8-bundle",
                target="https://api.example.com/v1/users?id=2&access_token=secret-token",
                mode="quick",
                findings=[finding],
                execution_context=_license_execution_context(),
            )
            html_path = write_html_report(
                out_dir=reports_dir,
                scan_id="phase8-bundle",
                target="https://api.example.com/v1/users?id=2&access_token=secret-token",
                mode="quick",
                findings=[finding],
                execution_context=_license_execution_context(),
            )

            bundle_info = create_delivery_bundle(
                bundle_dir=bundles_dir,
                scan_id="phase8-bundle",
                target="https://api.example.com/v1/users?id=2&access_token=secret-token",
                mode="quick",
                report_paths={"json": json_path, "html": html_path},
                preset="client-delivery",
                safe_mode=True,
                crawl_enabled=False,
                suppressed_count=2,
            )

            bundle_root = Path(bundle_info["bundle_path"])
            metadata = json.loads((bundle_root / "run_metadata" / "metadata.json").read_text(encoding="utf-8"))
            service_metadata = json.loads((bundle_root / "run_metadata" / "service_metadata.json").read_text(encoding="utf-8"))
            evidence = json.loads((bundle_root / "evidence" / "auth_diff_evidence.json").read_text(encoding="utf-8"))
            bundled_report_text = (bundle_root / "reports" / Path(json_path).name).read_text(encoding="utf-8")
            bundled_html_text = (bundle_root / "reports" / Path(html_path).name).read_text(encoding="utf-8")
            report_payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

            self.assertTrue((bundle_root / "README.md").exists())
            self.assertTrue((bundle_root / "summaries" / "operator_summary.md").exists())
            self.assertTrue((bundle_root / "summaries" / "findings_summary.json").exists())
            self.assertTrue((bundle_root / "evidence" / "evidence_index.json").exists())
            self.assertTrue((bundle_root / "reports" / Path(json_path).name).exists())
            self.assertTrue((bundle_root / "reports" / Path(html_path).name).exists())
            self.assertEqual(metadata["preset"], "client-delivery")
            self.assertTrue(metadata["safe_mode"])
            self.assertFalse(metadata["crawl_enabled"])
            self.assertEqual(metadata["suppressed_findings"], 2)
            self.assertEqual(metadata["validated_auth_findings"], 1)
            self.assertTrue(metadata["handoff_ready"])
            self.assertEqual(report_payload["execution_context"]["license_mode"], "tester")
            self.assertEqual(report_payload["execution_context"]["license_state"], "valid")
            self.assertEqual(report_payload["execution_context"]["license_key"], "<REDACTED>")
            self.assertEqual(metadata["execution_context"]["license_mode"], "tester")
            self.assertEqual(service_metadata["execution_context"]["license_tier"], "tester")
            self.assertEqual(evidence[0]["response_delta"]["length_delta"], 6700)
            self.assertIn("access_token=<REDACTED>", metadata["target"])
            self.assertNotIn("secret-token", json.dumps(metadata))
            self.assertNotIn("SHLK1", json.dumps(report_payload))
            self.assertNotIn("SHLK1", json.dumps(metadata))
            self.assertNotIn("eyJhbGci", bundled_report_text)
            self.assertNotIn("secret-session", bundled_report_text)
            self.assertNotIn("secret-token", bundled_html_text)
            self.assertIn("License mode", bundled_html_text)


if __name__ == "__main__":
    unittest.main()
