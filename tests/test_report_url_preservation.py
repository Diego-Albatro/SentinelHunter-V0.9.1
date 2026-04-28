import json
import tempfile
import unittest
from pathlib import Path

from core.reporting.report_writer import write_html_report, write_json_report
from core.finding_normalizer import normalize_finding


class ReportUrlPreservationTests(unittest.TestCase):
    def test_deep_discovered_url_is_preserved_in_json_report(self):
        root_target = "https://shop.example.com/"
        affected_url = "https://shop.example.com/account?prehydrateClick=true"
        finding = {
            "type": "sensitive_information_disclosure",
            "vuln_type": "sensitive_information_disclosure",
            "url": root_target,
            "affected_url": affected_url,
            "severity": "Medium",
            "confidence": 0.8,
            "risk_score": 5.0,
            "evidence": {
                "validation_status": "validated",
                "reportability": "client_reportable",
                "sample": "account prehydrate marker observed",
            },
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="url-preservation-deep",
                target=root_target,
                mode="balanced",
                findings=[finding],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

        reported = payload["findings"][0]
        self.assertEqual(payload["target"], root_target)
        self.assertEqual(reported["url"], affected_url)
        self.assertEqual(reported["affected_url"], affected_url)
        self.assertEqual(reported["evidence_summary"]["affected_endpoint"], affected_url)
        self.assertEqual(reported["evidence_structured"]["endpoint"], affected_url)

    def test_deep_discovered_url_is_rendered_in_html_report(self):
        root_target = "https://shop.example.com/"
        affected_url = "https://shop.example.com/cart?prehydrateClick=true"
        finding = {
            "type": "sensitive_information_disclosure",
            "vuln_type": "sensitive_information_disclosure",
            "url": root_target,
            "affected_url": affected_url,
            "severity": "Medium",
            "confidence": 0.8,
            "risk_score": 5.0,
            "evidence": {
                "validation_status": "validated",
                "reportability": "client_reportable",
                "sample": "cart prehydrate marker observed",
            },
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            html_path = write_html_report(
                out_dir=temp_dir,
                scan_id="url-preservation-html",
                target=root_target,
                mode="balanced",
                findings=[finding],
            )
            html_text = Path(html_path).read_text(encoding="utf-8")

        self.assertIn(
            "<div class='value break url-value'>https://shop.example.com/cart?prehydrateClick=true</div>",
            html_text,
        )
        self.assertNotIn(
            "<div class='value break url-value'>https://shop.example.com/</div>",
            html_text,
        )

    def test_root_only_finding_keeps_root_target(self):
        root_target = "https://shop.example.com/"
        finding = {
            "type": "security_header_missing",
            "vuln_type": "security_header_missing",
            "url": root_target,
            "severity": "Low",
            "confidence": 0.7,
            "risk_score": 2.0,
            "evidence": {
                "validation_status": "validated",
                "reportability": "client_reportable",
                "header": "Content-Security-Policy",
            },
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="url-preservation-root",
                target=root_target,
                mode="quick",
                findings=[finding],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

        reported = payload["findings"][0]
        self.assertEqual(payload["target"], root_target)
        self.assertEqual(reported["url"], root_target)
        self.assertEqual(reported["affected_url"], root_target)
        self.assertEqual(reported["evidence_summary"]["affected_endpoint"], root_target)

    def test_normalized_dict_finding_keeps_affected_url_in_json_and_html(self):
        root_target = "https://shop.example.com/"
        affected_url = "https://shop.example.com/account?prehydrateClick=true"
        finding = normalize_finding({
            "type": "sensitive_information_disclosure",
            "url": root_target,
            "affected_url": affected_url,
            "severity": "Medium",
            "confidence": 0.8,
            "risk_score": 5.0,
            "evidence": "account prehydrate marker observed",
        })

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="url-preservation-normalized-json",
                target=root_target,
                mode="deep",
                findings=[finding],
            )
            html_path = write_html_report(
                out_dir=temp_dir,
                scan_id="url-preservation-normalized-html",
                target=root_target,
                mode="deep",
                findings=[finding],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_text = Path(html_path).read_text(encoding="utf-8")

        reported = payload["findings"][0]
        self.assertEqual(reported["url"], affected_url)
        self.assertEqual(reported["affected_url"], affected_url)
        self.assertEqual(reported["evidence_summary"]["affected_endpoint"], affected_url)
        self.assertEqual(reported["evidence_structured"]["endpoint"], affected_url)
        self.assertIn(
            "<div class='value break url-value'>https://shop.example.com/account?prehydrateClick=true</div>",
            html_text,
        )

    def test_normalized_dict_finding_uses_evidence_summary_endpoint(self):
        root_target = "https://shop.example.com/"
        affected_url = "https://shop.example.com/cart?prehydrateClick=true"
        finding = normalize_finding({
            "type": "sensitive_information_disclosure",
            "url": root_target,
            "affected_url": root_target,
            "severity": "Medium",
            "confidence": 0.8,
            "risk_score": 5.0,
            "evidence_summary": {
                "affected_endpoint": affected_url,
            },
            "evidence": {
                "validation_status": "validated",
                "reportability": "client_reportable",
            },
        })

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="url-preservation-summary-endpoint",
                target=root_target,
                mode="deep",
                findings=[finding],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

        reported = payload["findings"][0]
        self.assertEqual(reported["url"], affected_url)
        self.assertEqual(reported["affected_url"], affected_url)
        self.assertEqual(reported["evidence_summary"]["affected_endpoint"], affected_url)

    def test_report_json_keeps_generated_at_and_adds_clear_time_fields(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="time-metadata-json",
                target="https://shop.example.com/",
                mode="deep",
                findings=[],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

        self.assertIn("generated_at", payload)
        self.assertIn("generated_at_utc", payload)
        self.assertIn("generated_at_local", payload)
        self.assertIn("timezone", payload)
        self.assertEqual(payload["generated_at"], payload["generated_at_utc"])
        self.assertTrue(payload["generated_at_utc"].endswith("Z"))

    def test_report_html_labels_generated_utc_and_local_times(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            html_path = write_html_report(
                out_dir=temp_dir,
                scan_id="time-metadata-html",
                target="https://shop.example.com/",
                mode="deep",
                findings=[],
            )
            html_text = Path(html_path).read_text(encoding="utf-8")

        self.assertIn("Generated UTC:", html_text)
        self.assertIn("Generated Local:", html_text)


if __name__ == "__main__":
    unittest.main()
