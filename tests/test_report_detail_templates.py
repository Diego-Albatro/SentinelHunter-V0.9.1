import json
import tempfile
import unittest
from pathlib import Path

from core.reporting.finding_detail_templates import apply_finding_detail_template
from core.reporting.report_writer import write_json_report


class ReportDetailTemplateTests(unittest.TestCase):
    def test_missing_security_header_gets_detail_template(self):
        affected_url = "https://example.com/account"
        finding = {
            "vuln_type": "missing_security_header",
            "parameter": "Permissions-Policy",
            "url": affected_url,
            "affected_url": affected_url,
        }

        enriched = apply_finding_detail_template(finding)

        self.assertIn("Permissions-Policy", enriched["summary"])
        self.assertIn("Security headers help", enriched["description"])
        self.assertIn("clickjacking", enriched["impact"])
        self.assertIn("Permissions-Policy", enriched["recommendation"])
        self.assertTrue(enriched["reproduction_steps"])
        self.assertEqual(enriched["url"], affected_url)
        self.assertEqual(enriched["affected_url"], affected_url)

    def test_missing_cookie_httponly_gets_specific_guidance(self):
        finding = {
            "vuln_type": "missing_cookie_flag",
            "parameter": "HTTPONLY",
            "url": "https://example.com/",
            "affected_url": "https://example.com/",
        }

        enriched = apply_finding_detail_template(finding)

        self.assertIn("HttpOnly", enriched["recommendation"])
        self.assertIn("client-side JavaScript", enriched["impact"])

    def test_client_config_exposure_gets_safe_non_overclaiming_detail(self):
        finding = {
            "vuln_type": "client_config_exposure",
            "parameter": "__config__",
            "url": "https://example.com/app",
            "affected_url": "https://example.com/app",
        }

        enriched = apply_finding_detail_template(finding)

        self.assertIn("Not all client-side configuration is secret", enriched["description"])
        self.assertIn("scope tokens", enriched["recommendation"])
        self.assertIn("rotate exposed sensitive credentials if they are confirmed sensitive", enriched["recommendation"])

    def test_existing_detail_fields_are_not_overwritten(self):
        finding = {
            "vuln_type": "missing_security_header",
            "parameter": "X-Frame-Options",
            "url": "https://example.com/",
            "description": "Custom description",
            "recommendation": "Custom recommendation",
            "reproduction_steps": ["Custom step"],
        }

        enriched = apply_finding_detail_template(finding)

        self.assertEqual(enriched["description"], "Custom description")
        self.assertEqual(enriched["recommendation"], "Custom recommendation")
        self.assertEqual(enriched["reproduction_steps"], ["Custom step"])

    def test_report_writer_outputs_detail_fields_for_passive_findings(self):
        finding = {
            "type": "missing_security_header",
            "vuln_type": "missing_security_header",
            "parameter": "Permissions-Policy",
            "url": "https://example.com/cart?prehydrateClick=true",
            "affected_url": "https://example.com/cart?prehydrateClick=true",
            "severity": "Low",
            "confidence": 0.95,
            "risk_score": 1.9,
            "evidence": {
                "validation_status": "validated",
                "reportability": "client_reportable",
            },
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="detail-template-report",
                target="https://example.com/",
                mode="deep",
                findings=[finding],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

        reported = payload["findings"][0]
        self.assertIn("Permissions-Policy", reported["description"] + reported["summary"])
        self.assertTrue(reported["impact"])
        self.assertTrue(reported["recommendation"])
        self.assertTrue(reported["reproduction_steps"])
        self.assertEqual(reported["url"], "https://example.com/cart?prehydrateClick=true")
        self.assertEqual(reported["affected_url"], "https://example.com/cart?prehydrateClick=true")


if __name__ == "__main__":
    unittest.main()
