import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from core.reporting.delivery_bundle import (
    inspect_delivery_bundle,
    load_engagement_manifest,
)
from core.reporting.delivery_bundle import create_delivery_bundle
from core.reporting.report_writer import write_html_report, write_json_report


def _finding():
    return {
        "type": "auth_diff",
        "vuln_type": "auth_diff",
        "url": "https://api.example.com/v1/users?id=2&access_token=secret-token",
        "affected_url": "https://api.example.com/v1/users?id=2&access_token=secret-token",
        "parameter": "id",
        "title": "Broken Object Level Authorization (BOLA)",
        "severity": "High",
        "confidence": 0.91,
        "risk_score": 8.5,
        "evidence": {
            "tested_value": "2",
            "status_user_a": 200,
            "status_user_b": 200,
            "user_a_length": 7000,
            "user_b_length": 300,
            "length_delta": 6700,
            "similarity": 0.0429,
            "validation_status": "validated",
            "validation_reason": "cross_user_protected_content_delta",
            "reportability": "client_reportable",
            "auth_context_validation": "multi_context_auth_observed",
        },
    }


def _manifest():
    return {
        "client_name": "Example Client",
        "project_name": "API Review",
        "engagement_name": "BOLA validation",
        "operator": "operator-1",
        "target": "https://api.example.com/v1/users/123",
        "scope_notes": "Authorized endpoint validation.",
        "preset": "client-delivery",
        "authorization_acknowledged": True,
        "review_state": "approved_for_client",
        "pricing_tier": "starter",
        "service_tags": ["api-security", "bola"],
    }


class Phase9ServiceOperationsTests(unittest.TestCase):
    def test_engagement_manifest_loads_and_rejects_missing_authorization(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "manifest.json"
            manifest_path.write_text(
                json.dumps({"engagement": _manifest()}),
                encoding="utf-8",
            )
            loaded, loaded_path = load_engagement_manifest(manifest_path)

            self.assertEqual(loaded["client_name"], "Example Client")
            self.assertEqual(loaded["review_state"], "approved_for_client")
            self.assertEqual(loaded_path, manifest_path.resolve())

            bad_manifest_path = Path(temp_dir) / "bad_manifest.json"
            bad_manifest = _manifest()
            bad_manifest["authorization_acknowledged"] = False
            bad_manifest_path.write_text(json.dumps(bad_manifest), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "authorization_acknowledged=true"):
                load_engagement_manifest(bad_manifest_path)

    def test_handoff_package_contains_review_summaries_zip_and_integrity(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            report_dir = temp_path / "reports"
            bundle_dir = temp_path / "bundles"

            json_path = write_json_report(
                out_dir=report_dir,
                scan_id="phase9-package",
                target="https://api.example.com/v1/users?id=2&access_token=secret-token",
                mode="quick",
                findings=[_finding()],
            )
            html_path = write_html_report(
                out_dir=report_dir,
                scan_id="phase9-package",
                target="https://api.example.com/v1/users?id=2&access_token=secret-token",
                mode="quick",
                findings=[_finding()],
            )

            bundle_info = create_delivery_bundle(
                bundle_dir=bundle_dir,
                scan_id="phase9-package",
                target="https://api.example.com/v1/users?id=2&access_token=secret-token",
                mode="quick",
                report_paths={"json": json_path, "html": html_path},
                preset="client-delivery",
                safe_mode=True,
                crawl_enabled=False,
                suppressed_count=1,
                engagement_manifest=_manifest(),
                review_state="approved_for_client",
                pricing_tier="starter",
                service_tags="api-security,bola",
                export_zip=True,
            )

            bundle_root = Path(bundle_info["bundle_path"])
            metadata = json.loads((bundle_root / "run_metadata" / "metadata.json").read_text(encoding="utf-8"))
            inspect_summary = inspect_delivery_bundle(bundle_root)
            archive_path = Path(bundle_info["archive_path"])
            combined = "".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in bundle_root.rglob("*")
                if path.is_file()
            )

            self.assertEqual(metadata["review_state"], "approved_for_client")
            self.assertTrue(metadata["client_approved"])
            self.assertEqual(metadata["engagement"]["client_name"], "Example Client")
            self.assertEqual(metadata["commercial"]["pricing_tier"], "starter")
            self.assertTrue((bundle_root / "handoff" / "HANDOFF.md").exists())
            self.assertTrue((bundle_root / "handoff" / "PRIMARY_ARTIFACT.txt").exists())
            self.assertTrue((bundle_root / "summaries" / "executive_summary.md").exists())
            self.assertTrue((bundle_root / "summaries" / "technical_summary.md").exists())
            self.assertTrue((bundle_root / "summaries" / "service_runbook.md").exists())
            self.assertTrue((bundle_root / "run_metadata" / "service_metadata.json").exists())
            self.assertTrue((bundle_root / "run_metadata" / "deliverable_manifest.json").exists())
            self.assertTrue((bundle_root / "run_metadata" / "checksums.json").exists())
            self.assertTrue(archive_path.exists())
            self.assertTrue(inspect_summary["integrity"]["verified"])
            self.assertEqual(inspect_summary["review_state"], "approved_for_client")
            self.assertTrue(inspect_summary["handoff_ready"])
            self.assertNotIn("secret-token", combined)

            with zipfile.ZipFile(archive_path) as archive:
                names = archive.namelist()

            self.assertTrue(any(name.endswith("run_metadata/checksums.json") for name in names))
            self.assertTrue(any(name.endswith("summaries/executive_summary.md") for name in names))

    def test_on_hold_review_state_blocks_handoff_ready_status(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            report_dir = Path(temp_dir) / "reports"
            json_path = write_json_report(
                out_dir=report_dir,
                scan_id="phase9-hold",
                target="https://api.example.com/v1/users/123",
                mode="quick",
                findings=[_finding()],
            )

            bundle_info = create_delivery_bundle(
                bundle_dir=Path(temp_dir) / "bundles",
                scan_id="phase9-hold",
                target="https://api.example.com/v1/users/123",
                mode="quick",
                report_paths={"json": json_path},
                preset="client-delivery",
                safe_mode=True,
                crawl_enabled=False,
                review_state="on_hold",
            )
            metadata = json.loads(Path(bundle_info["metadata_path"]).read_text(encoding="utf-8"))

        self.assertEqual(metadata["review_state"], "on_hold")
        self.assertFalse(metadata["handoff_ready"])
        self.assertFalse(metadata["delivery_ready"])


if __name__ == "__main__":
    unittest.main()
