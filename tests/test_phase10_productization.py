import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.product_registry import (
    cleanup_candidates,
    export_registry,
    generate_dashboard,
    get_run,
    import_registry,
    list_runs,
    load_product_profiles,
    read_registry,
    register_bundle,
    resolve_product_profile,
    write_registry,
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
        "validation_status": "validated",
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
        },
    }


def _manifest():
    return {
        "client_name": "Example Client",
        "project_name": "Product Ops",
        "engagement_name": "Phase 10 validation",
        "operator": "operator-1",
        "target": "https://api.example.com/v1/users/123",
        "scope_notes": "Authorized endpoint validation.",
        "preset": "client-delivery",
        "authorization_acknowledged": True,
        "review_state": "approved_for_client",
        "service_tags": ["phase10", "registry"],
    }


def _license_execution_context():
    return {
        "license_mode": "tester",
        "license_tier": "tester",
        "license_state": "valid",
        "license_id": "TEST-****",
        "expires_at": "2026-05-01T00:00:00Z",
        "module_access": "Core + selected safe modules",
        "license_key": "SHLK1.secret-license-key",
    }


def _make_bundle(temp_path, scan_id="phase10-run"):
    report_dir = temp_path / "reports"
    bundle_dir = temp_path / "bundles"
    target = "https://api.example.com/v1/users?id=2&access_token=secret-token"
    json_path = write_json_report(
        out_dir=report_dir,
        scan_id=scan_id,
        target=target,
        mode="quick",
        findings=[_finding()],
        execution_context=_license_execution_context(),
    )
    html_path = write_html_report(
        out_dir=report_dir,
        scan_id=scan_id,
        target=target,
        mode="quick",
        findings=[_finding()],
        execution_context=_license_execution_context(),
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
        suppressed_count=2,
        engagement_manifest=_manifest(),
        review_state="approved_for_client",
        service_tags="phase10,registry",
        export_zip=True,
        execution_context=_license_execution_context(),
    )


class Phase10ProductizationTests(unittest.TestCase):
    def test_bundle_registration_creates_safe_filterable_run_record(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            registry_path = temp_path / "registry.json"
            bundle_info = _make_bundle(temp_path)

            entry, written_path = register_bundle(bundle_info["bundle_path"], registry_path)
            registry_text = written_path.read_text(encoding="utf-8")
            filtered = list_runs(
                registry_path=registry_path,
                review_state="approved_for_client",
                preset="client-delivery",
                target="users",
                delivery_ready=True,
            )
            detail = get_run("phase10-run", registry_path=registry_path)

            self.assertEqual(entry["run_id"], "phase10-run")
            self.assertEqual(written_path, registry_path)
            self.assertEqual(len(filtered), 1)
            self.assertEqual(detail["review_state"], "approved_for_client")
            self.assertTrue(detail["safe_mode"])
            self.assertEqual(detail["license_mode"], "tester")
            self.assertEqual(detail["license_tier"], "tester")
            self.assertEqual(detail["execution_context"]["license_id"], "TEST-****")
            self.assertTrue(Path(detail["primary_artifact_path"]).exists())
            self.assertNotIn("secret-token", registry_text)
            self.assertNotIn("SHLK1", registry_text)

    def test_registry_export_import_dashboard_and_cleanup_are_safe(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            registry_path = temp_path / "registry.json"
            imported_registry_path = temp_path / "imported_registry.json"
            export_path = temp_path / "export.json"
            dashboard_path = temp_path / "dashboard.html"
            bundle_info = _make_bundle(temp_path, scan_id="phase10-export")

            register_bundle(bundle_info["bundle_path"], registry_path)
            destination, exported_count = export_registry(export_path, registry_path=registry_path)
            imported_path, imported_count = import_registry(destination, registry_path=imported_registry_path)
            dashboard, dashboard_count = generate_dashboard(
                output_path=dashboard_path,
                registry_path=imported_registry_path,
            )

            registry = read_registry(imported_registry_path)
            registry["runs"][0]["timestamp"] = "2020-01-01T00:00:00Z"
            write_registry(registry, imported_registry_path)
            candidates = cleanup_candidates(
                registry_path=imported_registry_path,
                older_than_days=1,
                mark_archived=True,
            )
            active_after_archive = list_runs(registry_path=imported_registry_path)
            archived_after_archive = list_runs(
                registry_path=imported_registry_path,
                include_archived=True,
            )

            self.assertEqual(exported_count, 1)
            self.assertEqual(imported_count, 1)
            self.assertEqual(dashboard_count, 1)
            self.assertTrue(imported_path.exists())
            self.assertTrue(dashboard.exists())
            self.assertEqual(len(candidates), 1)
            self.assertEqual(active_after_archive, [])
            self.assertEqual(len(archived_after_archive), 1)
            self.assertNotIn("secret-token", export_path.read_text(encoding="utf-8"))
            self.assertNotIn("secret-token", dashboard_path.read_text(encoding="utf-8"))

    def test_product_profiles_resolve_and_invalid_profiles_fail_clearly(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            profiles_path = Path(temp_dir) / "profiles.json"
            profiles_path.write_text(
                json.dumps({
                    "profiles": {
                        "client-handoff": {
                            "preset": "client-delivery",
                            "delivery_bundle": True,
                            "export_zip": True,
                        }
                    }
                }),
                encoding="utf-8",
            )

            profile, loaded_path = resolve_product_profile("client-handoff", profiles_path)

            self.assertEqual(profile["preset"], "client-delivery")
            self.assertEqual(profile["name"], "client-handoff")
            self.assertEqual(loaded_path, profiles_path)

            with self.assertRaisesRegex(ValueError, "Unknown product profile"):
                resolve_product_profile("missing", profiles_path)

    def test_product_profiles_fall_back_to_bundled_pyinstaller_resource(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            bundled_profiles = temp_path / "configs" / "product_profiles.json"
            bundled_profiles.parent.mkdir(parents=True)
            bundled_profiles.write_text(
                json.dumps({
                    "profiles": {
                        "packaged-profile": {
                            "preset": "api-endpoint-review",
                            "delivery_bundle": True,
                        }
                    }
                }),
                encoding="utf-8",
            )

            work_dir = temp_path / "clean_workdir"
            work_dir.mkdir()
            previous_cwd = Path.cwd()
            try:
                os.chdir(work_dir)
                with mock.patch("core.product_registry.sys._MEIPASS", str(temp_path), create=True):
                    profiles, loaded_path = load_product_profiles()
            finally:
                os.chdir(previous_cwd)

            self.assertIn("packaged-profile", profiles)
            self.assertEqual(loaded_path, bundled_profiles)


if __name__ == "__main__":
    unittest.main()
