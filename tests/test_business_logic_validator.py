import sys
import unittest

from core.business_logic.validator import validate_business_logic_evidence
from core.business_logic.verdicts import (
    REPORTABILITY_CLIENT_REPORTABLE,
    REPORTABILITY_INTERNAL_REVIEW,
    REPORTABILITY_SUPPRESSED,
    VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
    VERDICT_EXPECTED_BEHAVIOR,
    VERDICT_INSUFFICIENT_EVIDENCE,
    VERDICT_INTERESTING_VARIATION,
    VERDICT_UNSAFE_OR_UNAUTHORIZED,
)


def _coupon_manifest():
    return {
        "workflow": "coupon_reuse_check",
        "rule": "coupon may be used once per account",
        "target": "/api/coupons/apply",
        "method": "POST",
        "expected_behavior": "second_use_rejected",
        "evidence_required": [
            "first_use_success",
            "second_use_success",
            "cart_total_before",
            "cart_total_after_first",
            "cart_total_after_second",
            "controlled_test",
            "authorization_confirmed",
        ],
        "safe_test_coupon": "SAFE-TEST-ONLY",
        "max_replays": 1,
    }


class BusinessLogicValidatorTests(unittest.TestCase):
    def test_confirmed_coupon_reuse_violation_client_reportable(self):
        result = validate_business_logic_evidence(_coupon_manifest(), {
            "first_use_success": True,
            "second_use_success": True,
            "cart_total_before": 100,
            "cart_total_after_first": 90,
            "cart_total_after_second": 80,
            "controlled_test": True,
            "authorization_confirmed": True,
        })

        self.assertEqual(result["verdict"], VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG)
        self.assertEqual(result["reportability"], REPORTABILITY_CLIENT_REPORTABLE)
        self.assertEqual(result["reason"], "coupon_reuse_rule_violation")
        self.assertTrue(result["client_ready"])

    def test_coupon_second_use_rejected_is_expected_behavior(self):
        result = validate_business_logic_evidence(_coupon_manifest(), {
            "first_use_success": True,
            "second_use_success": False,
            "cart_total_before": 100,
            "cart_total_after_first": 90,
            "cart_total_after_second": 90,
            "controlled_test": True,
            "authorization_confirmed": True,
        })

        self.assertEqual(result["verdict"], VERDICT_EXPECTED_BEHAVIOR)
        self.assertEqual(result["reportability"], REPORTABILITY_SUPPRESSED)
        self.assertFalse(result["client_ready"])

    def test_missing_evidence_is_insufficient(self):
        result = validate_business_logic_evidence(_coupon_manifest(), {
            "first_use_success": True,
            "authorization_confirmed": True,
        })

        self.assertEqual(result["verdict"], VERDICT_INSUFFICIENT_EVIDENCE)
        self.assertEqual(result["reportability"], REPORTABILITY_INTERNAL_REVIEW)
        self.assertIn("second_use_success", result["missing_evidence"])
        self.assertFalse(result["client_ready"])

    def test_unauthorized_evidence_suppressed(self):
        result = validate_business_logic_evidence(_coupon_manifest(), {
            "authorization_confirmed": False,
        })

        self.assertEqual(result["verdict"], VERDICT_UNSAFE_OR_UNAUTHORIZED)
        self.assertEqual(result["reportability"], REPORTABILITY_SUPPRESSED)
        self.assertFalse(result["client_ready"])

    def test_second_success_without_total_proof_stays_internal_review(self):
        result = validate_business_logic_evidence(_coupon_manifest(), {
            "first_use_success": True,
            "second_use_success": True,
            "cart_total_before": 100,
            "cart_total_after_first": 90,
            "cart_total_after_second": 90,
            "controlled_test": True,
            "authorization_confirmed": True,
        })

        self.assertEqual(result["verdict"], VERDICT_INTERESTING_VARIATION)
        self.assertEqual(result["reportability"], REPORTABILITY_INTERNAL_REVIEW)
        self.assertFalse(result["client_ready"])

    def test_no_network_calls_are_required(self):
        network_modules = {"requests", "urllib.request", "http.client"}
        before = {name for name in network_modules if name in sys.modules}

        result = validate_business_logic_evidence(_coupon_manifest(), {
            "first_use_success": True,
            "second_use_success": False,
            "cart_total_before": 100,
            "cart_total_after_first": 90,
            "cart_total_after_second": 90,
            "controlled_test": True,
            "authorization_confirmed": True,
        })

        after = {name for name in network_modules if name in sys.modules}
        self.assertEqual(before, after)
        self.assertEqual(result["verdict"], VERDICT_EXPECTED_BEHAVIOR)


if __name__ == "__main__":
    unittest.main()
