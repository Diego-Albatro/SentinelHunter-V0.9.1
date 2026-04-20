import json
import tempfile
import unittest
from pathlib import Path

from core.reporting.report_writer import write_html_report, write_json_report


def _validated_auth_finding(url="https://api.example.com/v1/users?id=2", tested_value="2"):
    return {
        "type": "auth_diff",
        "vuln_type": "auth_diff",
        "url": url,
        "affected_url": url,
        "parameter": "id",
        "title": "Broken Object Level Authorization (BOLA)",
        "severity": "High",
        "confidence": 0.92,
        "risk_score": 8.7,
        "summary": "Cross-user object access was validated.",
        "request_example": "GET https://api.example.com/v1/users?id=2\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.fake",
        "evidence": {
            "tested_value": tested_value,
            "status_user_a": 200,
            "status_user_b": 200,
            "user_a_length": 7000,
            "user_b_length": 300,
            "length_difference": 6700,
            "length_delta": 6700,
            "similarity": 0.0429,
            "validation_status": "validated",
            "validation_reason": "cross_user_protected_content_delta",
            "reportability": "client_reportable",
            "auth_context_validation": "multi_context_auth_observed",
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret",
            "cookie": "session=secret-session-value",
        },
    }


class Phase7DeliveryLayerTests(unittest.TestCase):
    def test_validated_auth_evidence_is_packaged_and_redacted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="phase7-evidence",
                target="https://api.example.com/v1/users?id=2",
                mode="quick",
                findings=[_validated_auth_finding()],
            )
            html_path = write_html_report(
                out_dir=temp_dir,
                scan_id="phase7-evidence",
                target="https://api.example.com/v1/users?id=2",
                mode="quick",
                findings=[_validated_auth_finding()],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_text = Path(html_path).read_text(encoding="utf-8")

        finding = payload["findings"][0]
        serialized = json.dumps(payload)

        self.assertNotIn("eyJhbGci", serialized)
        self.assertNotIn("secret-session-value", serialized)
        self.assertEqual(finding["evidence_summary"]["status_user_a"], 200)
        self.assertEqual(finding["evidence_summary"]["status_user_b"], 200)
        self.assertEqual(finding["evidence_summary"]["length_delta"], 6700)
        self.assertEqual(
            finding["evidence_summary"]["auth_context_relationship"],
            "Authenticated User A vs Authenticated User B",
        )
        self.assertEqual(
            finding["evidence_summary"]["validation_reason"],
            "cross_user_protected_content_delta",
        )
        self.assertIn("deny-by-default", finding["recommendation"])
        self.assertIn("server-side authorization", finding["remediation"])
        self.assertEqual(payload["summary"]["validated_findings"], 1)
        self.assertEqual(payload["summary"]["validated_auth_findings"], 1)
        self.assertIn("Validated auth findings", html_text)
        self.assertIn("Delivery readiness", html_text)

    def test_duplicate_auth_findings_are_consolidated_without_losing_distinct_objects(self):
        duplicate = _validated_auth_finding()
        distinct = _validated_auth_finding(
            url="https://api.example.com/v1/users?id=3",
            tested_value="3",
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="phase7-dedup",
                target="https://api.example.com/v1/users",
                mode="quick",
                findings=[_validated_auth_finding(), duplicate, distinct],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

        self.assertEqual(payload["summary"]["total"], 2)
        consolidated = [
            finding
            for finding in payload["findings"]
            if finding["evidence_summary"].get("consolidated_instances") == 2
        ]
        self.assertEqual(len(consolidated), 1)

    def test_equivalent_auth_findings_consolidate_across_validation_metadata_sources(self):
        auth_diff = _validated_auth_finding()
        confirmed_bola = _validated_auth_finding()
        confirmed_bola["type"] = "confirmed_bola_candidate"
        confirmed_bola["vuln_type"] = "confirmed_bola_candidate"
        confirmed_bola["validation_status"] = "validated"
        confirmed_bola["validation_reason"] = "cross_user_protected_content_delta"
        confirmed_bola["evidence"] = dict(confirmed_bola["evidence"])
        confirmed_bola["evidence"].pop("validation_reason", None)
        confirmed_bola["evidence_summary"] = {
            "validation_status": "validated",
            "validation_reason": "cross_user_protected_content_delta",
            "tested_value": "2",
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="phase7-mixed-metadata-dedup",
                target="https://api.example.com/v1/users",
                mode="quick",
                findings=[auth_diff, confirmed_bola],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))

        self.assertEqual(payload["summary"]["total"], 1)
        self.assertEqual(payload["summary"]["validated_auth_findings"], 1)
        self.assertEqual(
            payload["findings"][0]["evidence_summary"].get("consolidated_instances"),
            2,
        )
        self.assertEqual(
            payload["findings"][0]["evidence_summary"].get("validation_reason"),
            "cross_user_protected_content_delta",
        )

    def test_remediation_guidance_is_added_to_major_delivery_findings(self):
        sensitive_finding = {
            "type": "sensitive_information_disclosure",
            "vuln_type": "sensitive_information_disclosure",
            "url": "https://api.example.com/v1/profile",
            "affected_url": "https://api.example.com/v1/profile",
            "severity": "Medium",
            "confidence": 0.8,
            "evidence": {
                "validation_status": "validated",
                "validation_reason": "sensitive_data_observed",
                "reportability": "client_reportable",
                "sample": "api_key=secret-value",
            },
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="phase7-remediation",
                target="https://api.example.com/v1/profile",
                mode="quick",
                findings=[sensitive_finding],
            )
            html_path = write_html_report(
                out_dir=temp_dir,
                scan_id="phase7-remediation",
                target="https://api.example.com/v1/profile",
                mode="quick",
                findings=[sensitive_finding],
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_text = Path(html_path).read_text(encoding="utf-8")

        finding = payload["findings"][0]
        self.assertIn("Minimize data returned", finding["recommendation"])
        self.assertIn("Minimize data returned", finding["remediation"])
        self.assertNotIn("secret-value", json.dumps(payload))
        self.assertNotIn("secret-value", html_text)

    def test_string_evidence_is_redacted_before_report_output(self):
        finding = {
            "type": "sensitive_information_disclosure",
            "vuln_type": "sensitive_information_disclosure",
            "url": "https://api.example.com/v1/profile",
            "affected_url": "https://api.example.com/v1/profile",
            "severity": "Medium",
            "evidence": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\nCookie: session=secret-session",
            "validation_status": "validated",
            "reportability": "client_reportable",
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="phase7-string-evidence",
                target="https://api.example.com/v1/profile",
                mode="quick",
                findings=[finding],
            )
            payload_text = Path(json_path).read_text(encoding="utf-8")

        self.assertNotIn("eyJhbGci", payload_text)
        self.assertNotIn("secret-session", payload_text)
        self.assertIn("Authorization: Bearer <REDACTED>", payload_text)


if __name__ == "__main__":
    unittest.main()
