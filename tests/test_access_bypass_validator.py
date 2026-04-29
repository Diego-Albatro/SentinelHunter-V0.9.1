import unittest

from core.access_bypass_validator import (
    CONFIRMED_ACCESS_BYPASS,
    NORMAL_AUTH_BEHAVIOR,
    SOFT_404_OR_DEFAULT_ERROR,
    classify_response_status,
    validate_access_bypass,
)


class AccessBypassValidatorTests(unittest.TestCase):
    def test_401_vs_200_normal_auth_behavior_not_vulnerability(self):
        result = validate_access_bypass(
            "https://api.example.com/account",
            baseline_response={"status_code": 401, "body": "Login required"},
            candidate_response={"status_code": 200, "body": "Welcome"},
            evidence={},
        )

        self.assertEqual(classify_response_status(401), "blocked_auth_required")
        self.assertEqual(result["verdict"], NORMAL_AUTH_BEHAVIOR)
        self.assertNotEqual(result["reportability"], "client_reportable")

    def test_403_default_denial_page_suppressed(self):
        default_body = "<html><title>Forbidden</title>Access denied</html>"

        result = validate_access_bypass(
            "https://api.example.com/admin",
            baseline_response={"status_code": 403, "body": default_body},
            candidate_response={"status_code": 403, "body": default_body},
            known_default_responses=[{"status_code": 403, "body": default_body}],
        )

        self.assertEqual(result["verdict"], SOFT_404_OR_DEFAULT_ERROR)
        self.assertNotEqual(result["reportability"], "client_reportable")

    def test_confirmed_access_bypass_requires_accessible_protected_content(self):
        result = validate_access_bypass(
            "https://api.example.com/users/123",
            baseline_response={"status_code": 403, "body": "Forbidden"},
            candidate_response={
                "status_code": 200,
                "body": '{"user_id":123,"email":"victim@example.com","account_id":"acct_1"}',
            },
            evidence={
                "sensitive_content_indicators": ["email", "account_id"],
                "protected_endpoint_accessible": True,
            },
        )

        self.assertEqual(result["verdict"], CONFIRMED_ACCESS_BYPASS)
        self.assertEqual(result["reportability"], "client_reportable")


if __name__ == "__main__":
    unittest.main()
