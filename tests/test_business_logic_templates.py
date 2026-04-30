import json
import unittest
from pathlib import Path

from core.business_logic.finding_builder import build_business_logic_finding
from core.business_logic.manifest import validate_business_logic_manifest
from core.business_logic.validator import validate_business_logic_evidence
from core.business_logic.verdicts import (
    REPORTABILITY_CLIENT_REPORTABLE,
    REPORTABILITY_SUPPRESSED,
    VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
    VERDICT_EXPECTED_BEHAVIOR,
    VERDICT_INSUFFICIENT_EVIDENCE,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = PROJECT_ROOT / "configs" / "business_logic"
DOC_PATH = PROJECT_ROOT / "docs" / "business_logic_dry_run.md"


def _load_json(name):
    return json.loads((TEMPLATE_DIR / name).read_text(encoding="utf-8"))


class BusinessLogicTemplateTests(unittest.TestCase):
    def test_coupon_manifest_template_is_valid(self):
        manifest = _load_json("coupon_reuse_manifest.example.json")

        result = validate_business_logic_manifest(manifest)

        self.assertTrue(result["ok"])
        self.assertEqual(result["errors"], [])

    def test_confirmed_evidence_template_confirms_bug(self):
        manifest = _load_json("coupon_reuse_manifest.example.json")
        evidence = _load_json("coupon_reuse_evidence_confirmed.example.json")

        validation = validate_business_logic_evidence(manifest, evidence)
        finding = build_business_logic_finding(manifest, validation)

        self.assertEqual(validation["verdict"], VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG)
        self.assertEqual(validation["reportability"], REPORTABILITY_CLIENT_REPORTABLE)
        self.assertIsNotNone(finding)
        self.assertEqual(finding["reportability"], REPORTABILITY_CLIENT_REPORTABLE)

    def test_expected_evidence_template_is_expected_behavior(self):
        manifest = _load_json("coupon_reuse_manifest.example.json")
        evidence = _load_json("coupon_reuse_evidence_expected.example.json")

        validation = validate_business_logic_evidence(manifest, evidence)

        self.assertEqual(validation["verdict"], VERDICT_EXPECTED_BEHAVIOR)
        self.assertEqual(validation["reportability"], REPORTABILITY_SUPPRESSED)
        self.assertFalse(validation["client_ready"])

    def test_insufficient_evidence_template_is_insufficient(self):
        manifest = _load_json("coupon_reuse_manifest.example.json")
        evidence = _load_json("coupon_reuse_evidence_insufficient.example.json")

        validation = validate_business_logic_evidence(manifest, evidence)

        self.assertEqual(validation["verdict"], VERDICT_INSUFFICIENT_EVIDENCE)
        self.assertTrue(validation["missing_evidence"])

    def test_documentation_mentions_dry_run_and_no_network(self):
        text = DOC_PATH.read_text(encoding="utf-8").lower()

        self.assertIn("dry-run", text)
        self.assertIn("offline", text)
        self.assertIn("do not perform http requests", text)
        self.assertIn("no live replay", text)


if __name__ == "__main__":
    unittest.main()
