from pathlib import Path

from fastapi.testclient import TestClient

from app.main import ScannerRunResult, Settings, create_app


class NoopScannerRunner:
    def run(self, scan, report_dir):
        report_dir = Path(report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        json_path = report_dir / "report_fake.json"
        html_path = report_dir / "report_fake.html"
        json_path.write_text(
            '{"scan_id":"fake","summary":{"total":0,"delivery_ready":false},"findings":[]}',
            encoding="utf-8",
        )
        html_path.write_text("<html><body>fake</body></html>", encoding="utf-8")
        return ScannerRunResult(json_path, html_path, "fake", {"total": 0, "delivery_ready": False})


def make_client(tmp_path, free_limit=2, pro_limit=100, throttle_seconds=0):
    settings = Settings(
        database_path=tmp_path / "plans.db",
        storage_root=tmp_path / "reports",
        jwt_secret="plan-test-secret",
        project_root=tmp_path,
        free_scan_limit=free_limit,
        pro_scan_limit=pro_limit,
        scan_creation_throttle_seconds=throttle_seconds,
    )
    return TestClient(create_app(settings=settings, scanner_runner=NoopScannerRunner()))


def register_and_login(client, email="plans@example.com"):
    register = client.post("/auth/register", json={"email": email, "password": "correct-horse-battery"})
    assert register.status_code == 201
    assert register.json()["plan_type"] == "free"
    assert register.json()["scans_limit"] >= 1
    login = client.post("/auth/login", json={"email": email, "password": "correct-horse-battery"})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def create_scan(client, headers, target):
    return client.post(
        "/scans",
        headers=headers,
        json={"target": target, "requested_mode": "quick"},
    )


def test_free_user_cannot_exceed_scan_limit(tmp_path):
    client = make_client(tmp_path, free_limit=2)
    headers = register_and_login(client)

    assert create_scan(client, headers, "https://example.com/one").status_code == 201
    assert create_scan(client, headers, "https://example.com/two").status_code == 201

    blocked = create_scan(client, headers, "https://example.com/three")
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "Scan limit reached. Upgrade your plan."

    me = client.get("/auth/me", headers=headers)
    assert me.json()["scans_used"] == 2
    assert me.json()["scans_limit"] == 2


def test_upgrade_endpoint_moves_user_to_pro_limit(tmp_path):
    client = make_client(tmp_path, free_limit=1, pro_limit=100)
    headers = register_and_login(client)
    assert create_scan(client, headers, "https://example.com/one").status_code == 201
    assert create_scan(client, headers, "https://example.com/two").status_code == 403

    upgraded = client.post("/billing/upgrade", headers=headers)
    assert upgraded.status_code == 200
    assert upgraded.json()["user"]["plan_type"] == "pro"
    assert upgraded.json()["user"]["scans_limit"] == 100
    assert upgraded.json()["billing"]["checkout_enabled"] is False

    allowed = create_scan(client, headers, "https://example.com/after-upgrade")
    assert allowed.status_code == 201


def test_scan_creation_throttle_is_per_user(tmp_path):
    client = make_client(tmp_path, free_limit=5, throttle_seconds=5)
    headers = register_and_login(client)

    assert create_scan(client, headers, "https://example.com/first").status_code == 201
    throttled = create_scan(client, headers, "https://example.com/second")
    assert throttled.status_code == 429
    assert throttled.json()["detail"] == "Please wait before creating another scan."
    assert int(throttled.headers["retry-after"]) >= 1


def test_dashboard_shows_plan_and_upgrade_action(tmp_path):
    client = make_client(tmp_path, free_limit=2)
    response = client.post(
        "/register",
        data={"email": "dashboard-plan@example.com", "password": "correct-horse-battery"},
        follow_redirects=False,
    )
    assert response.status_code == 303

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "free plan" in dashboard.text
    assert "0 of 2 scans used" in dashboard.text
    assert "Upgrade to pro" in dashboard.text

    upgraded = client.post("/dashboard/billing/upgrade", follow_redirects=False)
    assert upgraded.status_code == 303
    dashboard = client.get("/dashboard")
    assert "pro plan" in dashboard.text
    assert "pro active" in dashboard.text
