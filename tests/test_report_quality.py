import json
import tempfile
import unittest
from pathlib import Path

from core.report_quality import build_report_quality_context
from core.reporting.report_writer import write_html_report, write_json_report


def _finding(vuln_type="xss", severity="Medium", validated=False, reportability="client_reportable"):
    return {
        "vuln_type": vuln_type,
        "type": vuln_type,
        "title": "Validated finding",
        "severity": severity,
        "url": "https://example.com/path?q=1",
        "affected_url": "https://example.com/path?q=1",
        "evidence": {
            "validation_status": "validated" if validated else "observed",
            "reportability": reportability,
        },
    }


class ReportQualityTests(unittest.TestCase):
    def test_low_confidence_when_seed_only_no_auth_no_inputs(self):
        context = build_report_quality_context({
            "discovery_quality": "seed_only",
            "auth_quality": "none",
            "selected_url_count": 1,
        }, [])

        self.assertEqual(context["report_confidence"], "low")
        self.assertFalse(context["client_ready"])
        self.assertIn("discovery_seed_only", context["client_ready_blockers"])
        self.assertIn("input_quality_low", context["client_ready_blockers"])
        self.assertIn("no_client_reportable_findings", context["client_ready_blockers"])

    def test_medium_confidence_when_api_inputs_exist(self):
        context = build_report_quality_context({
            "discovery_quality": "degraded",
            "auth_quality": "none",
            "selected_url_count": 10,
            "api_like_candidates": 7,
        }, [_finding(validated=False, reportability="client_reportable")])

        self.assertIn(context["input_quality"], {"medium", "high"})
        self.assertEqual(context["report_confidence"], "medium")
        self.assertFalse(context["client_ready"])

    def test_high_confidence_with_validated_client_reportable_findings(self):
        context = build_report_quality_context({
            "discovery_quality": "normal",
            "auth_quality": "none",
            "selected_url_count": 10,
            "api_like_candidates": 7,
            "parameterized_url_candidates": 3,
        }, [_finding(validated=True, reportability="client_reportable")])

        self.assertEqual(context["report_confidence"], "high")
        self.assertTrue(context["client_ready"])

    def test_auth_findings_blocked_when_auth_quality_weak(self):
        context = build_report_quality_context({
            "discovery_quality": "normal",
            "auth_quality": "weak",
            "selected_url_count": 10,
            "api_like_candidates": 7,
            "parameterized_url_candidates": 3,
        }, [_finding(vuln_type="bola", validated=True, reportability="client_reportable")])

        self.assertFalse(context["client_ready"])
        self.assertIn("auth_quality_not_strong", context["client_ready_blockers"])

    def test_business_logic_confirmed_sets_business_logic_quality_confirmed(self):
        context = build_report_quality_context({
            "discovery_quality": "normal",
            "auth_quality": "none",
            "selected_url_count": 10,
            "api_like_candidates": 7,
            "parameterized_url_candidates": 3,
        }, [_finding(vuln_type="business_logic_bug", validated=True, reportability="client_reportable")])

        self.assertEqual(context["business_logic_quality"], "confirmed")

    def test_report_writer_includes_quality_fields(self):
        finding = _finding(validated=True, reportability="client_reportable")
        execution_context = {
            "discovery_quality": "normal",
            "auth_quality": "none",
            "selected_url_count": 10,
            "api_like_candidates": 7,
            "parameterized_url_candidates": 3,
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                temp_dir,
                "quality-json",
                "https://example.com",
                "deep",
                [finding],
                execution_context=execution_context,
            )
            html_path = write_html_report(
                temp_dir,
                "quality-html",
                "https://example.com",
                "deep",
                [finding],
                execution_context=execution_context,
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_text = Path(html_path).read_text(encoding="utf-8")

        self.assertIn("report_confidence", payload)
        self.assertIn("input_quality", payload)
        self.assertIn("business_logic_quality", payload)
        self.assertIn("client_ready_blockers", payload)
        self.assertIn("quality_warnings", payload)
        self.assertIn("Report Quality", html_text)
        self.assertIn("Report confidence", html_text)
        self.assertIn("Input quality", html_text)
        self.assertIn("Business logic quality", html_text)
        self.assertIn("Client-ready blockers", html_text)


if __name__ == "__main__":
    unittest.main()
