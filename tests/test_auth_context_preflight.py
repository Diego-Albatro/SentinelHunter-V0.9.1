import json
import tempfile
import unittest
from pathlib import Path

from core.auth_context_preflight import evaluate_auth_preflight
from core.reporting.report_writer import write_html_report, write_json_report
from core.scanner import _auth_preflight_execution_context
from core.scan_controller import _filter_reportable_findings, _promote_strong_auth_findings


def _weak_auth_preflight_fields():
    return {
        "auth_quality": "weak",
        "auth_preflight_passed": False,
        "auth_preflight_reasons": ["user_a_weak_or_invalid", "user_b_weak_or_invalid"],
        "authenticated_surface_count": 0,
        "sensitive_endpoint_count": 0,
        "user_specific_marker_count": 0,
        "auth_preflight_recommendation": "Use two different authenticated users.",
    }


class AuthContextPreflightTests(unittest.TestCase):
    def test_no_contexts_auth_quality_none(self):
        result = evaluate_auth_preflight()

        self.assertEqual(result["auth_quality"], "none")
        self.assertFalse(result["auth_preflight_passed"])
        self.assertIn("no_auth_contexts", result["reasons"])

    def test_weak_contexts_do_not_pass(self):
        result = evaluate_auth_preflight(
            auth_context_profiles={
                "user_a": {"cookies": {"session": "a"}},
                "user_b": {"cookies": {"session": "b"}},
            },
            auth_context_sanity={
                "has_user_a": True,
                "has_user_b": True,
                "user_a_classification": "WEAK_AUTH_CONTEXT",
                "user_b_classification": "WEAK_AUTH_CONTEXT",
                "user_a_vs_user_b_distinct": False,
            },
        )

        self.assertEqual(result["auth_quality"], "weak")
        self.assertFalse(result["auth_preflight_passed"])

    def test_partial_context_does_not_allow_client_reportable_auth(self):
        result = evaluate_auth_preflight(
            auth_context_profiles={
                "user_a": {"cookies": {"session": "a"}},
                "user_b": {"cookies": {"session": "b"}},
            },
            auth_context_sanity={
                "has_user_a": True,
                "has_user_b": True,
                "user_a_classification": "VALID_AUTH_CONTEXT",
                "user_b_classification": "VALID_AUTH_CONTEXT",
                "user_a_distinct": True,
                "user_b_distinct": True,
                "user_a_vs_user_b_distinct": False,
                "checked_endpoints": 1,
                "user_a_metrics": {"protected_success_count": 1, "distinct_response_count": 1},
                "user_b_metrics": {"protected_success_count": 1, "distinct_response_count": 1},
            },
        )

        self.assertEqual(result["auth_quality"], "partial")
        self.assertFalse(result["auth_preflight_passed"])

    def test_strong_contexts_pass(self):
        result = evaluate_auth_preflight(
            auth_context_profiles={
                "user_a": {"cookies": {"session": "a"}},
                "user_b": {"cookies": {"session": "b"}},
            },
            auth_context_sanity={
                "has_user_a": True,
                "has_user_b": True,
                "user_a_classification": "VALID_AUTH_CONTEXT",
                "user_b_classification": "VALID_AUTH_CONTEXT",
                "user_a_distinct": True,
                "user_b_distinct": True,
                "user_a_vs_user_b_distinct": True,
                "checked_endpoints": 2,
                "user_a_metrics": {"protected_success_count": 1, "distinct_response_count": 1},
                "user_b_metrics": {"protected_success_count": 1, "distinct_response_count": 1},
            },
        )

        self.assertEqual(result["auth_quality"], "strong")
        self.assertTrue(result["auth_preflight_passed"])

    def test_auth_diff_promotion_blocked_when_preflight_weak(self):
        finding = {
            "type": "auth_diff",
            "vuln_type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "severity": "Critical",
            "evidence": {
                "status": 200,
                "status_user_a": 200,
                "status_user_b": 200,
                "user_a_length": 12000,
                "user_b_length": 200,
                "length_delta": 11800,
                "length_difference": 11800,
                "similarity": 0.02,
                "auth_context_validation": "multi_context_auth_observed",
                "user_a_context_validation": "VALID_AUTH_CONTEXT",
                "user_b_context_validation": "VALID_AUTH_CONTEXT",
                "user_a_vs_user_b_distinct": True,
                **_weak_auth_preflight_fields(),
            },
        }

        promoted_findings, promoted_count = _promote_strong_auth_findings([finding])
        filtered, suppressed = _filter_reportable_findings(promoted_findings)

        self.assertEqual(promoted_count, 0)
        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)
        self.assertEqual(finding["evidence"]["validation_status"], "needs_manual_review")
        self.assertEqual(finding["evidence"]["reportability"], "internal_review")
        self.assertEqual(finding["evidence"]["validation_reason"], "auth_preflight_not_strong")

    def test_report_metadata_includes_auth_quality(self):
        execution_context = _auth_preflight_execution_context({
            "auth_preflight_result": {
                "auth_quality": "weak",
                "auth_preflight_passed": False,
                "reasons": ["user_contexts_not_distinct"],
                "authenticated_surface_count": 0,
                "user_specific_marker_count": 0,
                "recommendation": "Use two different authenticated users.",
            }
        })

        with tempfile.TemporaryDirectory() as tmp_dir:
            json_path = write_json_report(
                tmp_dir,
                "scan-1",
                "https://example.com",
                "quick",
                [],
                execution_context=execution_context,
            )
            html_path = write_html_report(
                tmp_dir,
                "scan-1",
                "https://example.com",
                "quick",
                [],
                execution_context=execution_context,
            )

            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html = Path(html_path).read_text(encoding="utf-8")

        self.assertIn("generated_at", payload)
        self.assertIn("generated_at_utc", payload)
        self.assertIn("generated_at_local", payload)
        self.assertIn("timezone", payload)
        self.assertEqual(payload["auth_quality"], "weak")
        self.assertFalse(payload["auth_preflight_passed"])
        self.assertEqual(payload["auth_preflight_reasons"], ["user_contexts_not_distinct"])
        self.assertIn("Auth Context Quality", html)


if __name__ == "__main__":
    unittest.main()
