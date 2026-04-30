import unittest

from core.access_bypass_validator import (
    ACCESSIBLE,
    BLOCKED_AUTH_REQUIRED,
    CONFIRMED_ACCESS_BYPASS,
    INSUFFICIENT_EVIDENCE,
    INTERESTING_VARIATION,
    LIKELY_ACCESS_BYPASS,
    NORMAL_AUTH_BEHAVIOR,
    SOFT_404_OR_DEFAULT_ERROR,
    classify_response_status,
    validate_access_bypass,
    validate_access_bypass_candidate,
)
from core.scan_controller import _filter_reportable_findings, _promote_strong_auth_findings


class AccessBypassValidatorTests(unittest.TestCase):
    def test_401_classifies_auth_required(self):
        result = validate_access_bypass(
            "https://api.example.com/account",
            baseline_response={"status_code": 401, "body": "Login required"},
            candidate_response={"status_code": 200, "body": "Welcome user"},
            evidence={},
        )

        self.assertEqual(classify_response_status(401), BLOCKED_AUTH_REQUIRED)
        self.assertEqual(result["baseline_classification"], BLOCKED_AUTH_REQUIRED)
        self.assertEqual(result["candidate_classification"], ACCESSIBLE)
        self.assertEqual(result["verdict"], NORMAL_AUTH_BEHAVIOR)
        self.assertNotEqual(result["reportability"], "client_reportable")

    def test_403_default_denial_suppressed(self):
        default_body = "<html><title>Forbidden</title>Access denied</html>"

        result = validate_access_bypass(
            "https://api.example.com/admin",
            baseline_response={"status_code": 403, "body": default_body},
            candidate_response={"status_code": 403, "body": default_body},
            known_default_responses=[{"status_code": 403, "body": default_body}],
        )

        self.assertEqual(result["verdict"], SOFT_404_OR_DEFAULT_ERROR)
        self.assertTrue(result["default_denial_detected"])
        self.assertNotEqual(result["reportability"], "client_reportable")

    def test_404_to_200_without_protected_content_is_not_reportable(self):
        result = validate_access_bypass(
            "https://api.example.com/users/123",
            baseline_response={"status_code": 404, "body": "Not found", "length": 120},
            candidate_response={
                "status_code": 200,
                "body": "Generic page content changed substantially but exposes no protected data.",
                "length": 4200,
            },
            evidence={},
        )

        self.assertIn(result["verdict"], {INTERESTING_VARIATION, INSUFFICIENT_EVIDENCE})
        self.assertNotEqual(result["reportability"], "client_reportable")

    def test_confirmed_access_bypass_requires_protected_content(self):
        result = validate_access_bypass_candidate(
            {"status_code": 403, "body": "Forbidden"},
            {
                "status_code": 200,
                "body": "PROTECTED_CONTENT_MARKER user_private_data",
            },
            "https://api.example.com/users/123",
            protected_markers=["PROTECTED_CONTENT_MARKER", "user_private_data"],
        )

        self.assertEqual(result["verdict"], CONFIRMED_ACCESS_BYPASS)
        self.assertEqual(result["reportability"], "client_reportable")
        self.assertTrue(result["baseline_default_denial_detected"])
        self.assertFalse(result["default_denial_detected"])
        self.assertIn("PROTECTED_CONTENT_MARKER", result["protected_content_indicators"])

    def test_status_only_change_not_reportable(self):
        result = validate_access_bypass(
            "https://api.example.com/admin",
            baseline_response={"status_code": 403, "body": "Forbidden", "length": 40},
            candidate_response={
                "status_code": 200,
                "body": "Administrative page shell changed but contains no user-owned data.",
                "length": 3600,
            },
            evidence={},
            allow_status_only=True,
        )

        self.assertIn(result["verdict"], {INTERESTING_VARIATION, LIKELY_ACCESS_BYPASS})
        self.assertEqual(result["reportability"], "internal_review")

    def test_403_to_200_generic_login_without_markers_suppressed(self):
        result = validate_access_bypass(
            "https://api.example.com/admin",
            baseline_response={"status_code": 403, "body": "Forbidden"},
            candidate_response={
                "status_code": 200,
                "body": "<html><title>Login</title>Please sign in to continue.</html>",
            },
            evidence={},
        )

        self.assertIn(result["verdict"], {NORMAL_AUTH_BEHAVIOR, SOFT_404_OR_DEFAULT_ERROR})
        self.assertNotEqual(result["reportability"], "client_reportable")

    def test_auth_diff_status_delta_uses_access_bypass_gate(self):
        finding = {
            "type": "auth_diff",
            "vuln_type": "auth_diff",
            "url": "https://api.example.com/v1/users/123",
            "severity": "Critical",
            "evidence": {
                "status_user_a": 200,
                "status_user_b": 404,
                "user_a_length": 12000,
                "user_b_length": 200,
                "length_delta": 11800,
                "similarity": 0.02,
                "identifier_fields": [],
                "ownership_indicators": [],
                "validation_reason": "cross_context_authorization_boundary_difference",
                "auth_context_validation": "multi_context_auth_observed",
                "user_a_context_validation": "VALID_AUTH_CONTEXT",
                "user_b_context_validation": "VALID_AUTH_CONTEXT",
                "user_a_vs_user_b_distinct": True,
            },
        }

        promoted_findings, promoted_count = _promote_strong_auth_findings([finding])
        filtered, suppressed = _filter_reportable_findings(promoted_findings)

        self.assertEqual(promoted_count, 0)
        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)
        self.assertEqual(finding["evidence"]["validation_status"], "needs_manual_review")
        self.assertEqual(finding["evidence"]["reportability"], "internal_review")
        self.assertEqual(
            finding["evidence"]["validation_reason"],
            "status_delta_without_ownership_proof",
        )
        self.assertIn(
            finding["evidence"]["access_bypass_verdict"],
            {INTERESTING_VARIATION, INSUFFICIENT_EVIDENCE, SOFT_404_OR_DEFAULT_ERROR},
        )
        self.assertNotEqual(
            finding["evidence"]["access_bypass_reportability"],
            "client_reportable",
        )


if __name__ == "__main__":
    unittest.main()
