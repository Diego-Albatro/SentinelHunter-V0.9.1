import inspect
import unittest

import core.business_logic.finding_builder as finding_builder_module
from core.business_logic.finding_builder import (
    build_business_logic_finding,
    build_business_logic_review_record,
)
from core.business_logic.verdicts import (
    REPORTABILITY_CLIENT_REPORTABLE,
    REPORTABILITY_INTERNAL_REVIEW,
    VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
    VERDICT_INTERESTING_VARIATION,
    VERDICT_LIKELY_BUSINESS_LOGIC_BUG,
)


def _coupon_manifest():
    return {
        "workflow": "coupon_reuse_check",
        "rule": "coupon may be used once per account",
        "target": "/api/coupons/apply",
        "method": "POST",
        "expected_behavior": "second_use_rejected",
        "safe_test_coupon": "SAFE-TEST-ONLY",
    }


def _confirmed_validation_result():
    return {
        "workflow": "coupon_reuse_check",
        "rule": "coupon may be used once per account",
        "verdict": VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
        "reportability": REPORTABILITY_CLIENT_REPORTABLE,
        "confidence": 0.95,
        "reason": "coupon_reuse_rule_violation",
        "missing_evidence": [],
        "observed_behavior": "second_coupon_use_applied_repeated_benefit",
        "expected_behavior": "second_use_rejected",
        "evidence_summary": {
            "first_use_success": True,
            "second_use_success": True,
            "cart_total_before": 100,
            "cart_total_after_first": 90,
            "cart_total_after_second": 80,
            "controlled_test": True,
            "authorization_confirmed": True,
        },
        "safety_notes": ["dry_run_only", "no_network_calls"],
        "client_ready": True,
    }


class BusinessLogicFindingBuilderTests(unittest.TestCase):
    def test_confirmed_business_logic_result_builds_client_reportable_finding(self):
        finding = build_business_logic_finding(_coupon_manifest(), _confirmed_validation_result())

        self.assertIsNotNone(finding)
        self.assertEqual(finding["vuln_type"], "business_logic_bug")
        self.assertEqual(finding["validation_status"], "validated")
        self.assertEqual(finding["reportability"], REPORTABILITY_CLIENT_REPORTABLE)
        self.assertEqual(finding["severity"], "High")
        self.assertIn("coupon may be used once per account", finding["title"])
        self.assertEqual(finding["affected_url"], "/api/coupons/apply")
        self.assertEqual(finding["evidence_summary"]["workflow"], "coupon_reuse_check")
        self.assertEqual(finding["evidence_summary"]["rule"], "coupon may be used once per account")
        self.assertEqual(finding["evidence_summary"]["expected_behavior"], "second_use_rejected")
        self.assertEqual(
            finding["evidence_summary"]["observed_behavior"],
            "second_coupon_use_applied_repeated_benefit",
        )

    def test_non_client_ready_result_returns_none(self):
        result = _confirmed_validation_result()
        result.update({
            "verdict": VERDICT_INTERESTING_VARIATION,
            "reportability": REPORTABILITY_INTERNAL_REVIEW,
            "client_ready": False,
        })

        self.assertIsNone(build_business_logic_finding(_coupon_manifest(), result))

    def test_review_record_for_likely_bug_is_internal_review(self):
        result = _confirmed_validation_result()
        result.update({
            "verdict": VERDICT_LIKELY_BUSINESS_LOGIC_BUG,
            "reportability": REPORTABILITY_INTERNAL_REVIEW,
            "client_ready": False,
        })

        record = build_business_logic_review_record(_coupon_manifest(), result)

        self.assertIsNotNone(record)
        self.assertEqual(record["validation_status"], "needs_manual_review")
        self.assertEqual(record["reportability"], REPORTABILITY_INTERNAL_REVIEW)

    def test_reproduction_steps_are_safe_and_controlled(self):
        finding = build_business_logic_finding(_coupon_manifest(), _confirmed_validation_result())
        steps_text = " ".join(finding["reproduction_steps"]).lower()

        self.assertIn("authorized test account", steps_text)
        self.assertIn("staging", steps_text)
        self.assertNotIn("purchase", steps_text)
        self.assertNotIn("refund", steps_text)
        self.assertNotIn("real payment", steps_text)

    def test_builder_has_no_network_imports(self):
        source = inspect.getsource(finding_builder_module)

        for forbidden in ("requests", "urllib", "http.client", "aiohttp", "socket", "subprocess"):
            self.assertNotIn(f"import {forbidden}", source)
            self.assertNotIn(f"from {forbidden}", source)


if __name__ == "__main__":
    unittest.main()
