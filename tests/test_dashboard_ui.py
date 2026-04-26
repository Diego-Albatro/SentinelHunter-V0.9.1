import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import ScannerRunResult, Settings, create_app


class FakeScannerRunner:
    def __init__(self):
        self.calls = 0

    def run(self, scan, report_dir):
        self.calls += 1
        report_dir = Path(report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        scanner_scan_id = f"scanner-{scan.scan_id}"
        summary = {
            "total": 2,
            "by_severity": {"high": 1, "low": 1},
            "by_type": {"test_finding": 2},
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
        html_path.write_text("<html><body>dashboard report ready</body></html>", encoding="utf-8")
        return ScannerRunResult(json_path, html_path, scanner_scan_id, summary)


def build_app(tmp_path):
    runner = FakeScannerRunner()
    settings = Settings(
        database_path=tmp_path / "dashboard.db",
        storage_root=tmp_path / "reports",
        jwt_secret="dashboard-test-secret",
        project_root=tmp_path,
    )
    app = create_app(settings=settings, scanner_runner=runner)
    app.state.fake_runner = runner
    return app


def register_from_ui(client, email):
    response = client.post(
        "/register",
        data={"email": email, "password": "correct-horse-battery"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard"


def login_from_ui(client, email):
    response = client.post(
        "/login",
        data={"email": email, "password": "correct-horse-battery"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard"


def test_dashboard_auth_scan_and_report_flow(tmp_path):
    client = TestClient(build_app(tmp_path))

    blocked = client.get("/dashboard", follow_redirects=False)
    assert blocked.status_code == 303
    assert blocked.headers["location"].startswith("/login")

    register_from_ui(client, "dashboard@example.com")
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Scan activity" in dashboard.text

    logout = client.post("/logout", follow_redirects=False)
    assert logout.status_code == 303
    assert client.get("/dashboard", follow_redirects=False).headers["location"].startswith("/login")

    login_from_ui(client, "dashboard@example.com")
    created = client.post(
        "/dashboard/scans/new",
        data={
            "target": "https://example.com/account/123",
            "requested_mode": "quick",
            "max_urls": "5",
            "exact_target_only": "on",
        },
        follow_redirects=False,
    )
    assert created.status_code == 303
    detail_url = created.headers["location"]
    assert client.app.state.fake_runner.calls == 0

    queued_detail = client.get(detail_url)
    assert queued_detail.status_code == 200
    assert "queued" in queued_detail.text
    assert "Open HTML report" not in queued_detail.text
    assert "data-scan-detail" in queued_detail.text

    list_status = client.get("/dashboard/scans/status")
    assert list_status.status_code == 200
    assert list_status.json()["items"][0]["status"] == "queued"
    assert list_status.json()["items"][0]["report_ready"] is False

    detail_status = client.get(f"{detail_url}/status")
    assert detail_status.status_code == 200
    assert detail_status.json()["scan"]["status"] == "queued"
    assert detail_status.json()["scan"]["links"]["detail"] == detail_url

    processed = client.app.state.scan_service.process_next_queued_scan()
    assert processed.status == "completed"
    assert client.app.state.fake_runner.calls == 1

    scans = client.get("/dashboard/scans")
    assert scans.status_code == 200
    assert "https://example.com/account/123" in scans.text
    assert "completed" in scans.text
    assert "report_" not in scans.text

    detail = client.get(detail_url)
    assert detail.status_code == 200
    assert "Open HTML report" in detail.text
    assert "Download JSON" in detail.text
    assert "report_" not in detail.text

    detail_status = client.get(f"{detail_url}/status")
    assert detail_status.status_code == 200
    assert detail_status.json()["scan"]["status"] == "completed"
    assert detail_status.json()["scan"]["report_ready"] is True
    assert detail_status.json()["scan"]["summary"]["total"] == 2
    assert detail_status.json()["scan"]["links"]["html_report"].endswith("/report/html")

    html_report = client.get(f"{detail_url}/report/html")
    assert html_report.status_code == 200
    assert "dashboard report ready" in html_report.text

    json_report = client.get(f"{detail_url}/download/json")
    assert json_report.status_code == 200
    assert json_report.headers["content-type"].startswith("application/json")
    assert json_report.json()["summary"]["total"] == 2


def test_dashboard_does_not_expose_another_users_scan(tmp_path):
    app = build_app(tmp_path)
    owner = TestClient(app)
    other = TestClient(app)

    register_from_ui(owner, "owner@example.com")
    register_from_ui(other, "other@example.com")

    created = owner.post(
        "/dashboard/scans/new",
        data={"target": "https://example.com/owned", "requested_mode": "quick"},
        follow_redirects=False,
    )
    assert created.status_code == 303
    owner.app.state.scan_service.process_next_queued_scan()

    blocked_detail = other.get(created.headers["location"])
    assert blocked_detail.status_code == 404
    assert "That scan is not available." in blocked_detail.text

    other_list = other.get("/dashboard/scans")
    assert other_list.status_code == 200
    assert "https://example.com/owned" not in other_list.text
