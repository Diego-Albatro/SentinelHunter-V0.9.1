import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from core.product_registry import get_run, list_runs, register_bundle
from core.reporting.delivery_bundle import create_delivery_bundle, inspect_delivery_bundle
from core.reporting.report_writer import write_html_report, write_json_report
from core.workspace_portability import (
    export_workspace,
    import_workspace,
    inspect_workspace_archive,
)


def _finding(run_suffix=""):
    return {
        "type": "auth_diff",
        "vuln_type": "auth_diff",
        "url": f"https://api.example.com/v1/users?id={run_suffix or '2'}&access_token=secret-token",
        "affected_url": f"https://api.example.com/v1/users?id={run_suffix or '2'}&access_token=secret-token",
        "parameter": "id",
        "title": "Broken Object Level Authorization (BOLA)",
        "severity": "High",
        "confidence": 0.91,
        "risk_score": 8.5,
        "validation_status": "validated",
        "evidence": {
            "tested_value": run_suffix or "2",
            "status_user_a": 200,
            "status_user_b": 200,
            "user_a_length": 7000,
            "user_b_length": 300,
            "length_delta": 6700,
            "similarity": 0.0429,
            "validation_status": "validated",
            "validation_reason": "cross_user_protected_content_delta",
        },
    }


def _make_bundle(temp_path, scan_id, target_suffix="2"):
    report_dir = temp_path / f"reports_{scan_id}"
    bundle_dir = temp_path / "bundles"
    target = f"https://api.example.com/v1/users?id={target_suffix}&access_token=secret-token"
    json_path = write_json_report(
        out_dir=report_dir,
        scan_id=scan_id,
        target=target,
        mode="quick",
        findings=[_finding(target_suffix)],
    )
    html_path = write_html_report(
        out_dir=report_dir,
        scan_id=scan_id,
        target=target,
        mode="quick",
        findings=[_finding(target_suffix)],
    )
    return create_delivery_bundle(
        bundle_dir=bundle_dir,
        scan_id=scan_id,
        target=target,
        mode="quick",
        report_paths={"json": json_path, "html": html_path},
        preset="client-delivery",
        safe_mode=True,
        crawl_enabled=False,
        suppressed_count=1,
        engagement_manifest={
            "client_name": "Portable Client",
            "project_name": "Workspace Export",
            "engagement_name": "Phase 11",
            "operator": "operator-1",
            "target": target,
            "scope_notes": "Authorized endpoint validation.",
            "preset": "client-delivery",
            "authorization_acknowledged": True,
            "review_state": "approved_for_client",
        },
        review_state="approved_for_client",
        export_zip=True,
    )


class Phase11WorkspacePortabilityTests(unittest.TestCase):
    def test_selected_workspace_export_contains_registry_bundles_and_no_secrets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            registry_path = temp_path / "registry.json"
            bundle_one = _make_bundle(temp_path, "phase11-one", "2")
            bundle_two = _make_bundle(temp_path, "phase11-two", "3")
            register_bundle(bundle_one["bundle_path"], registry_path)
            register_bundle(bundle_two["bundle_path"], registry_path)

            archive_path = temp_path / "selected_workspace.zip"
            export_summary = export_workspace(
                archive_path,
                registry_path=registry_path,
                run_ids=["phase11-one"],
            )
            inspect_summary = inspect_workspace_archive(archive_path)

            with zipfile.ZipFile(archive_path) as archive:
                names = archive.namelist()
                combined = b"".join(archive.read(name) for name in names if not name.endswith("/"))

            self.assertEqual(export_summary["run_count"], 1)
            self.assertEqual(inspect_summary["run_count"], 1)
            self.assertEqual(inspect_summary["run_ids"], ["phase11-one"])
            self.assertTrue(inspect_summary["integrity"]["verified"])
            self.assertTrue(any(name.endswith("workspace_export/registry.json") for name in names))
            self.assertTrue(any("workspace_export/bundles/sentinelhunter_phase11-one/" in name for name in names))
            self.assertNotIn(b"secret-token", combined)
            self.assertNotIn(str(temp_path).encode("utf-8"), combined)

    def test_full_workspace_import_rehydrates_paths_and_bundle_integrity(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            source_registry = temp_path / "source_registry.json"
            imported_registry = temp_path / "imported_registry.json"
            import_dir = temp_path / "imported"
            bundle_one = _make_bundle(temp_path, "phase11-import-one", "2")
            bundle_two = _make_bundle(temp_path, "phase11-import-two", "3")
            register_bundle(bundle_one["bundle_path"], source_registry)
            register_bundle(bundle_two["bundle_path"], source_registry)

            archive_path = temp_path / "full_workspace.zip"
            export_workspace(archive_path, registry_path=source_registry)
            import_summary = import_workspace(
                archive_path,
                destination_dir=import_dir,
                registry_path=imported_registry,
            )
            runs = list_runs(registry_path=imported_registry)
            detail = get_run("phase11-import-one", registry_path=imported_registry)
            bundle_summary = inspect_delivery_bundle(detail["bundle_path"])
            imported_metadata_text = (
                Path(detail["bundle_path"]) / "run_metadata" / "metadata.json"
            ).read_text(encoding="utf-8")

            self.assertEqual(import_summary["run_count"], 2)
            self.assertEqual(len(runs), 2)
            self.assertTrue(Path(detail["bundle_path"]).exists())
            self.assertTrue(Path(detail["primary_artifact_path"]).exists())
            self.assertNotIn(str(temp_path / "bundles"), detail["bundle_path"])
            self.assertNotIn(str(temp_path / "bundles"), imported_metadata_text)
            self.assertIsNone(bundle_summary["archive_path"])
            self.assertTrue(bundle_summary["integrity"]["verified"])
            self.assertEqual(bundle_summary["scan_id"], "phase11-import-one")

    def test_filtered_export_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            registry_path = temp_path / "registry.json"
            bundle_one = _make_bundle(temp_path, "phase11-filter-one", "2")
            bundle_two = _make_bundle(temp_path, "phase11-filter-two", "3")
            register_bundle(bundle_one["bundle_path"], registry_path)
            register_bundle(bundle_two["bundle_path"], registry_path)

            archive_path = temp_path / "filtered_workspace.zip"
            export_workspace(
                archive_path,
                registry_path=registry_path,
                filters={"preset": "client-delivery", "delivery_ready": True},
            )
            inspect_summary = inspect_workspace_archive(archive_path)
            self.assertEqual(inspect_summary["run_count"], 2)

            tampered_path = temp_path / "tampered_workspace.zip"
            with zipfile.ZipFile(archive_path) as source, zipfile.ZipFile(tampered_path, "w") as target:
                for name in source.namelist():
                    payload = source.read(name)
                    if name.endswith("workspace_export/registry.json"):
                        registry = json.loads(payload.decode("utf-8"))
                        registry["runs"][0]["target"] = "tampered"
                        payload = json.dumps(registry).encode("utf-8")
                    target.writestr(name, payload)

            with self.assertRaisesRegex(ValueError, "integrity|Integrity|checksum|verification|mismatch|failed"):
                import_workspace(
                    tampered_path,
                    destination_dir=temp_path / "tampered_import",
                    registry_path=temp_path / "tampered_registry.json",
                )


if __name__ == "__main__":
    unittest.main()
