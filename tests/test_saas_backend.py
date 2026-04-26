import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import ScannerRunResult, Settings, create_app


class FakeScannerRunner:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = 0

    def run(self, scan, report_dir):
        self.calls += 1
        if self.fail or "fail" in scan.target:
            raise RuntimeError("fake scanner failure")

        report_dir = Path(report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        scanner_scan_id = f"scanner-{scan.scan_id}"
        summary = {
            "total": 1,
            "by_severity": {"high": 1},
            "by_type": {"test_finding": 1},
            "validated_findings": 1,
            "validated_auth_findings": 0,
            "delivery_ready": True,
        }
        json_path = report_dir / f"report_{scanner_scan_id}.json"
        html_path = report_dir / f"report_{scanner_scan_id}.html"
        json_path.write_text(
            json.dumps(
                {
                    "scan_id": scanner_scan_id,
                    "target": scan.target,
                    "mode": scan.effective_mode,
                    "summary": summary,
                    "findings": [],
                }
            ),
            encoding="utf-8",
        )
        html_path.write_text("<html><body>fake SentinelHunter report</body></html>", encoding="utf-8")
        return ScannerRunResult(
            json_path=json_path,
            html_path=html_path,
            scanner_scan_id=scanner_scan_id,
            summary=summary,
        )


def make_client(tmp_path, runner=None):
    runner = runner or FakeScannerRunner()
    settings = Settings(
        database_path=tmp_path / "sentinelhunter_saas.db",
        storage_root=tmp_path / "reports",
        jwt_secret="test-secret",
        project_root=tmp_path,
    )
    return TestClient(create_app(settings=settings, scanner_runner=runner))


def register_and_login(client, email):
    register = client.post("/auth/register", json={"email": email, "password": "correct-horse-battery"})
    assert register.status_code == 201
    login = client.post("/auth/login", json={"email": email, "password": "correct-horse-battery"})
    assert login.status_code == 200
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_auth_scan_lifecycle_and_report_flow(tmp_path):
    runner = FakeScannerRunner()
    client = make_client(tmp_path, runner=runner)
    headers = register_and_login(client, "user@example.com")

    me = client.get("/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "user@example.com"

    created = client.post(
        "/scans",
        headers=headers,
        json={
            "target": "https://example.com/account/123",
            "requested_mode": "quick",
            "max_urls": 5,
            "crawl_enabled": True,
            "exact_target_only": True,
        },
    )
    assert created.status_code == 201
    scan = created.json()
    assert scan["status"] == "queued"
    assert scan["effective_mode"] == "quick"
    assert scan["max_urls"] == 1
    assert scan["crawl_enabled"] is False
    assert scan["report"] is None
    assert runner.calls == 0

    listed = client.get("/scans", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["items"][0]["scan_id"] == scan["scan_id"]
    assert listed.json()["items"][0]["status"] == "queued"

    fetched = client.get(f"/scans/{scan['scan_id']}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["status"] == "queued"
    assert client.get(f"/scans/{scan['scan_id']}/report/json", headers=headers).status_code == 409

    processed = client.app.state.scan_service.process_next_queued_scan()
    assert processed.status == "completed"
    assert runner.calls == 1

    fetched = client.get(f"/scans/{scan['scan_id']}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["status"] == "completed"
    assert fetched.json()["report_json_path"].endswith(".json")
    assert fetched.json()["report"]["summary"]["total"] == 1

    json_report = client.get(f"/scans/{scan['scan_id']}/report/json", headers=headers)
    assert json_report.status_code == 200
    assert json_report.json()["scan_id"] == fetched.json()["scanner_scan_id"]

    html_report = client.get(f"/scans/{scan['scan_id']}/report/html", headers=headers)
    assert html_report.status_code == 200
    assert "fake SentinelHunter report" in html_report.text

    json_download = client.get(f"/scans/{scan['scan_id']}/download/json", headers=headers)
    assert json_download.status_code == 200
    assert json_download.headers["content-type"].startswith("application/json")


def test_users_cannot_access_other_users_scans_or_reports(tmp_path):
    client = make_client(tmp_path)
    user_a = register_and_login(client, "owner@example.com")
    user_b = register_and_login(client, "other@example.com")

    created = client.post(
        "/scans",
        headers=user_a,
        json={"target": "https://example.com/", "requested_mode": "quick"},
    )
    assert created.status_code == 201
    scan_id = created.json()["scan_id"]
    client.app.state.scan_service.process_next_queued_scan()

    assert client.get(f"/scans/{scan_id}", headers=user_b).status_code == 404
    assert client.get(f"/scans/{scan_id}/report/json", headers=user_b).status_code == 404
    assert client.get(f"/scans/{scan_id}/report/html", headers=user_b).status_code == 404


def test_failed_scan_records_failure_state(tmp_path):
    client = make_client(tmp_path, runner=FakeScannerRunner(fail=True))
    headers = register_and_login(client, "failure@example.com")

    created = client.post(
        "/scans",
        headers=headers,
        json={"target": "https://example.com/fail", "requested_mode": "quick"},
    )
    assert created.status_code == 201
    scan_id = created.json()["scan_id"]
    assert created.json()["status"] == "queued"

    processed = client.app.state.scan_service.process_next_queued_scan()
    assert processed.status == "failed"

    fetched = client.get(f"/scans/{scan_id}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["status"] == "failed"
    assert "fake scanner failure" in fetched.json()["error_message"]
    assert client.get(f"/scans/{scan_id}/report/json", headers=headers).status_code == 409
