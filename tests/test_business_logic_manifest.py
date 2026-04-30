import unittest

from core.business_logic.manifest import validate_business_logic_manifest


def _valid_coupon_manifest(**overrides):
    manifest = {
        "workflow": "coupon_reuse_check",
        "rule": "one coupon use per user",
        "target": "/api/coupons/apply",
        "method": "POST",
        "expected_behavior": "second_use_rejected",
        "evidence_required": [
            "first_use_success",
            "second_use_success",
            "controlled_test",
            "authorization_confirmed",
        ],
        "safe_test_coupon": "SAFE-TEST-ONLY",
        "max_replays": 1,
    }
    manifest.update(overrides)
    return manifest


class BusinessLogicManifestTests(unittest.TestCase):
    def test_valid_coupon_reuse_manifest_passes(self):
        result = validate_business_logic_manifest(_valid_coupon_manifest())

        self.assertTrue(result["ok"])
        self.assertEqual(result["manifest"]["workflow"], "coupon_reuse_check")
        self.assertEqual(result["manifest"]["method"], "POST")
        self.assertEqual(result["errors"], [])

    def test_missing_required_manifest_fields_fail(self):
        result = validate_business_logic_manifest({
            "workflow": "coupon_reuse_check",
            "method": "POST",
        })

        self.assertFalse(result["ok"])
        error_fields = {error["field"] for error in result["errors"]}
        self.assertIn("rule", error_fields)
        self.assertIn("target", error_fields)
        self.assertIn("expected_behavior", error_fields)
        self.assertIn("evidence_required", error_fields)

    def test_invalid_method_fails(self):
        result = validate_business_logic_manifest(_valid_coupon_manifest(method="TRACE"))

        self.assertFalse(result["ok"])
        self.assertIn(
            {"field": "method", "message": "method_must_be_supported_http_method"},
            result["errors"],
        )

    def test_coupon_manifest_recommends_safe_coupon(self):
        result = validate_business_logic_manifest(_valid_coupon_manifest(safe_test_coupon=""))

        self.assertTrue(result["ok"])
        self.assertIn(
            {
                "field": "safe_test_coupon",
                "message": "safe_test_coupon_recommended_for_coupon_reuse_check",
            },
            result["warnings"],
        )

    def test_max_replays_must_be_small_non_negative(self):
        negative_result = validate_business_logic_manifest(_valid_coupon_manifest(max_replays=-1))
        too_large_result = validate_business_logic_manifest(_valid_coupon_manifest(max_replays=10))

        self.assertFalse(negative_result["ok"])
        self.assertIn(
            {"field": "max_replays", "message": "max_replays_must_be_non_negative"},
            negative_result["errors"],
        )
        self.assertFalse(too_large_result["ok"])
        self.assertIn(
            {"field": "max_replays", "message": "max_replays_must_be_small"},
            too_large_result["errors"],
        )


if __name__ == "__main__":
    unittest.main()
