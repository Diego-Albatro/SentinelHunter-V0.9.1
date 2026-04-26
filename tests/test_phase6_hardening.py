import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.scan_controller import (
    ScanController,
    _auth_validation_decision,
    _filter_reportable_findings,
)
from core.stages.active_stage import (
    is_browser_executable_xss_response,
    validate_reflected_xss_payload,
)
from core.scanner import (
    apply_scan_config,
    apply_real_target_safe_overrides,
    validate_real_target_safe_target,
)
from core.reporting.report_writer import write_json_report


class SimpleArgs:
    mode = "deep"
    crawl = True
    no_crawl = False
    max_urls = 25


class Phase6HardeningTests(unittest.TestCase):
    def _valid_distinct_auth_context_fields(self):
        return {
            "auth_context_validation": "multi_context_auth_observed",
            "user_a_context_validation": "VALID_AUTH_CONTEXT",
            "user_b_context_validation": "VALID_AUTH_CONTEXT",
            "user_a_vs_user_b_distinct": True,
        }

    def test_real_target_safe_blocks_root_urls(self):
        accepted, reason = validate_real_target_safe_target("https://example.com/")

        self.assertFalse(accepted)
        self.assertIn("Root or bare-domain targets are blocked", reason)

    def test_real_target_safe_accepts_endpoint_urls(self):
        accepted, reason = validate_real_target_safe_target(
            "https://api.example.com/v1/users/123"
        )

        self.assertTrue(accepted)
        self.assertEqual(reason, "accepted")

    def test_real_target_safe_overrides_force_low_noise_settings(self):
        args = SimpleArgs()

        apply_real_target_safe_overrides(args)

        self.assertEqual(args.mode, "quick")
        self.assertTrue(args.no_crawl)
        self.assertFalse(args.crawl)
        self.assertEqual(args.max_urls, 1)

    def test_config_can_enable_real_target_safe_mode(self):
        args = SimpleNamespace(
            url=None,
            mode=None,
            max_urls=None,
            features=None,
            enable_modules=False,
            print_findings=False,
            verbose=False,
            report=False,
            report_formats=None,
            out_dir="reports",
            real_target_safe=False,
            auth_label=None,
            auth_header=None,
            auth_cookie=None,
        )

        apply_scan_config(
            args,
            {
                "target": "https://api.example.com/v1/users/123",
                "real_target_safe": True,
            },
            Path("configs/example_scan.json"),
        )

        self.assertTrue(args.real_target_safe)

    def test_scan_controller_enforces_controlled_execution_settings(self):
        controller = ScanController(
            target="https://api.example.com/v1/users/123",
            mode="deep",
            no_crawl=False,
            max_urls_override=20,
            controlled_execution=True,
        )

        self.assertEqual(controller.mode, "quick")
        self.assertTrue(controller.no_crawl)
        self.assertEqual(controller.max_urls_override, 1)

    def test_normal_scan_controller_settings_are_not_overridden(self):
        controller = ScanController(
            target="https://example.com/",
            mode="deep",
            no_crawl=False,
            max_urls_override=20,
            controlled_execution=False,
        )

        self.assertEqual(controller.mode, "deep")
        self.assertFalse(controller.no_crawl)
        self.assertEqual(controller.max_urls_override, 20)

    def test_meaningful_auth_diff_survives_validation_gate(self):
        finding = {
            "type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "evidence": {
                "status_user_a": 200,
                "status_user_b": 200,
                "user_a_length": 6000,
                "user_b_length": 400,
                "length_delta": 5600,
                "similarity": 0.0667,
                **self._valid_distinct_auth_context_fields(),
            },
        }

        keep, status, reason = _auth_validation_decision(finding)

        self.assertTrue(keep)
        self.assertEqual(status, "validated")
        self.assertIn("cross_user", reason)

    def test_legacy_multi_context_auth_diff_without_final_sanity_is_suppressed(self):
        finding = {
            "type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "evidence": {
                "status_user_a": 200,
                "status_user_b": 200,
                "user_a_length": 6000,
                "user_b_length": 400,
                "length_delta": 5600,
                "similarity": 0.0667,
                "auth_context_validation": "multi_context_auth_observed",
            },
        }

        keep, status, reason = _auth_validation_decision(finding)

        self.assertFalse(keep)
        self.assertEqual(status, "suppressed_noise")
        self.assertEqual(reason, "missing_final_auth_context_validation")

    def test_weak_404_200_auth_diff_with_080_similarity_is_suppressed(self):
        finding = {
            "type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "evidence": {
                "status_user_a": 404,
                "status_user_b": 200,
                "user_a_length": 800,
                "user_b_length": 1000,
                "length_delta": 200,
                "similarity": 0.80,
                **self._valid_distinct_auth_context_fields(),
            },
        }

        filtered, suppressed = _filter_reportable_findings([finding])

        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)
        self.assertEqual(finding["evidence"]["validation_status"], "suppressed_noise")
        self.assertEqual(finding["evidence"]["validation_reason"], "non_2xx_status_pair_not_client_reportable")
        self.assertEqual(finding["evidence"]["reportability"], "suppressed")

    def test_confirmed_bola_requires_explicit_second_response_status(self):
        finding = {
            "type": "confirmed_bola_candidate",
            "url": "https://api.example.com/v1/users/123",
            "evidence": {
                "status_user_a": 200,
                "user_a_length": 6000,
                "user_b_length": 400,
                "length_delta": 5600,
                "similarity": 0.0667,
                **self._valid_distinct_auth_context_fields(),
            },
        }

        filtered, suppressed = _filter_reportable_findings([finding])

        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)
        self.assertEqual(finding["evidence"]["validation_status"], "suppressed_noise")
        self.assertEqual(finding["evidence"]["validation_reason"], "missing_status_pair")
        self.assertEqual(finding["evidence"]["reportability"], "suppressed")

    def test_confirmed_bola_strong_2xx_low_similarity_survives(self):
        finding = {
            "type": "confirmed_bola_candidate",
            "url": "https://api.example.com/v1/users/123",
            "evidence": {
                "status_user_a": 200,
                "status_user_b": 200,
                "user_a_length": 6000,
                "user_b_length": 400,
                "length_delta": 5600,
                "similarity": 0.0667,
                **self._valid_distinct_auth_context_fields(),
            },
        }

        keep, status, reason = _auth_validation_decision(finding)

        self.assertTrue(keep)
        self.assertEqual(status, "validated")
        self.assertEqual(reason, "confirmed_bola_protected_content_difference")

    def test_weak_cosmetic_auth_diff_is_suppressed(self):
        finding = {
            "type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "evidence": {
                "status_user_a": 200,
                "status_user_b": 200,
                "user_a_length": 1200,
                "user_b_length": 1190,
                "length_delta": 10,
                "similarity": 0.9917,
                "auth_context_validation": "multi_context_auth_observed",
            },
        }

        filtered, suppressed = _filter_reportable_findings([finding])

        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)
        self.assertEqual(finding["evidence"]["validation_status"], "suppressed_noise")
        self.assertEqual(finding["evidence"]["reportability"], "suppressed")

    def test_cache_artifact_auth_diff_is_suppressed(self):
        finding = {
            "type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "evidence": {
                "status_user_a": 200,
                "status_user_b": 200,
                "length_delta": 6000,
                "similarity": 0.1,
                "difference_type": "cache_artifact",
                "auth_context_validation": "multi_context_auth_observed",
            },
        }

        filtered, suppressed = _filter_reportable_findings([finding])

        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)

    def test_unvalidated_reflected_xss_is_suppressed(self):
        finding = {
            "type": "xss_reflected",
            "url": "https://example.com/search?q=<script>XSS</script>",
            "parameter": "q",
            "severity": "High",
            "confidence": 0.9,
            "risk_score": 7.0,
            "evidence": {},
        }

        filtered, suppressed = _filter_reportable_findings([finding])

        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)
        self.assertEqual(finding["evidence"]["validation_status"], "suppressed_noise")
        self.assertEqual(finding["evidence"]["reportability"], "suppressed")

    def test_validated_reflected_xss_survives_validation_gate(self):
        finding = {
            "type": "xss_reflected",
            "url": "https://example.com/search?q=%3Cscript%3EXSS123%3C/script%3E",
            "parameter": "q",
            "severity": "High",
            "confidence": 0.9,
            "risk_score": 7.0,
            "payload": "<script>XSS123</script>",
            "evidence": {
                "validation_status": "validated",
                "validation_reason": "reflected_payload_executable_context",
                "reportability": "client_reportable",
                "context": "html",
                "payload_reflected": True,
            },
        }

        filtered, suppressed = _filter_reportable_findings([finding])

        self.assertEqual(filtered, [finding])
        self.assertEqual(suppressed, 0)
        self.assertEqual(finding["evidence"]["validation_status"], "validated")
        self.assertEqual(finding["evidence"]["reportability"], "client_reportable")

    def test_reflected_xss_requires_browser_executable_response(self):
        marker = "XSS123"
        payload = f"<script>{marker}</script>"
        body = f'{{"q": "{payload}"}}'

        valid, reason = validate_reflected_xss_payload("html", marker, payload, body)

        self.assertTrue(valid)
        self.assertIsNone(reason)
        self.assertFalse(
            valid and is_browser_executable_xss_response({
                "headers": {"Content-Type": "application/json"}
            })
        )
        self.assertTrue(
            valid and is_browser_executable_xss_response({
                "headers": {"Content-Type": "text/html; charset=utf-8"}
            })
        )

    def test_suppressed_findings_do_not_leak_to_json_report(self):
        suppressed = {
            "type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "severity": "High",
            "confidence": 0.7,
            "risk_score": 7.0,
            "evidence": {
                "validation_status": "suppressed",
                "reportability": "suppressed",
                "length_delta": 10,
                "similarity": 0.99,
            },
        }
        validated = {
            "type": "auth_diff",
            "url": "https://api.example.com/v1/users/456",
            "severity": "High",
            "confidence": 0.9,
            "risk_score": 8.0,
            "evidence": {
                "status_user_a": 200,
                "status_user_b": 200,
                "user_a_length": 7000,
                "user_b_length": 300,
                "length_delta": 6700,
                "similarity": 0.0429,
                "validation_status": "validated",
                "reportability": "client_reportable",
                "auth_context_validation": "multi_context_auth_observed",
            },
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = write_json_report(
                out_dir=temp_dir,
                scan_id="phase6-test",
                target="https://api.example.com/v1/users/456",
                mode="quick",
                findings=[suppressed, validated],
            )
            payload = json.loads(Path(report_path).read_text(encoding="utf-8"))

        self.assertEqual(payload["summary"]["total"], 1)
        self.assertEqual(
            payload["findings"][0]["url"],
            "https://api.example.com/v1/users/456",
        )


if __name__ == "__main__":
    unittest.main()
