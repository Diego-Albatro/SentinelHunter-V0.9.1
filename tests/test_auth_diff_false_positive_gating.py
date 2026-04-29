import unittest

from core.scan_controller import _filter_reportable_findings, _promote_strong_auth_findings


def _valid_distinct_auth_context_fields():
    return {
        "auth_context_validation": "multi_context_auth_observed",
        "user_a_context_validation": "VALID_AUTH_CONTEXT",
        "user_b_context_validation": "VALID_AUTH_CONTEXT",
        "user_a_vs_user_b_distinct": True,
    }


class AuthDiffFalsePositiveGatingTests(unittest.TestCase):
    def test_200_vs_404_without_ownership_is_not_client_reportable(self):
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
                **_valid_distinct_auth_context_fields(),
            },
        }

        promoted_findings, promoted_count = _promote_strong_auth_findings([finding])
        filtered, suppressed = _filter_reportable_findings(promoted_findings)

        self.assertEqual(promoted_count, 0)
        self.assertEqual(filtered, [])
        self.assertEqual(suppressed, 1)
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(finding["evidence"]["validation_status"], "needs_manual_review")
        self.assertEqual(finding["evidence"]["reportability"], "internal_review")
        self.assertEqual(
            finding["evidence"]["validation_reason"],
            "status_delta_without_ownership_proof",
        )


if __name__ == "__main__":
    unittest.main()
