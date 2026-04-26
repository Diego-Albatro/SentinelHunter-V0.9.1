import json
import threading
from pathlib import Path

from app.main import AppDatabase, ScanCreateRequest, ScanService, ScannerRunResult, Settings, hash_password
from app.worker import process_once


class CountingScannerRunner:
    def __init__(self):
        self.calls = 0
        self.scan_ids = []
        self.lock = threading.Lock()

    def run(self, scan, report_dir):
        with self.lock:
            self.calls += 1
            self.scan_ids.append(scan.scan_id)
        report_dir = Path(report_dir)
        report_dir.mkdir(parents=True, exist_ok=True)
        scanner_scan_id = f"scanner-{scan.scan_id}"
        summary = {
            "total": 1,
            "by_severity": {"low": 1},
            "by_type": {"queue_test": 1},
            "validated_findings": 0,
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
        html_path.write_text("<html><body>queue worker report</body></html>", encoding="utf-8")
        return ScannerRunResult(json_path, html_path, scanner_scan_id, summary)


class BlockingScannerRunner(CountingScannerRunner):
    def __init__(self, expected_running=2):
        super().__init__()
        self.expected_running = expected_running
        self.active = 0
        self.max_active = 0
        self.all_running = threading.Event()

    def run(self, scan, report_dir):
        with self.lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            if self.active >= self.expected_running:
                self.all_running.set()
        try:
            self.all_running.wait(timeout=5)
            return super().run(scan, report_dir)
        finally:
            with self.lock:
                self.active -= 1


def build_service(
    tmp_path,
    runner=None,
    user_max_running_scans=2,
    global_max_running_scans=0,
    throttle_seconds=0,
):
    settings = Settings(
        database_path=tmp_path / "queue.db",
        storage_root=tmp_path / "reports",
        jwt_secret="queue-test-secret",
        project_root=tmp_path,
        worker_recover_after_seconds=0,
        scan_creation_throttle_seconds=throttle_seconds,
        user_max_running_scans=user_max_running_scans,
        global_max_running_scans=global_max_running_scans,
    )
    db = AppDatabase(
        settings.database_path,
        free_scan_limit=settings.free_scan_limit,
        pro_scan_limit=settings.pro_scan_limit,
        scan_creation_throttle_seconds=settings.scan_creation_throttle_seconds,
        user_max_running_scans=settings.user_max_running_scans,
        global_max_running_scans=settings.global_max_running_scans,
    )
    db.initialize()
    from app.main import ReportStorage

    return ScanService(
        db=db,
        storage=ReportStorage(settings.storage_root),
        runner=runner or CountingScannerRunner(),
        settings=settings,
    )


def create_user(service, email="queue@example.com"):
    return service.db.create_user(email, hash_password("correct-horse-battery"))


def test_process_once_claims_and_completes_queued_scan(tmp_path):
    runner = CountingScannerRunner()
    service = build_service(tmp_path, runner=runner)
    user = create_user(service)

    created = service.create_scan(
        user,
        ScanCreateRequest(target="https://example.com/queued", requested_mode="quick"),
    )
    assert created.status == "queued"
    assert runner.calls == 0

    processed = process_once(service, recover_stale_after_seconds=0)
    assert processed.status == "completed"
    assert runner.calls == 1

    final = service.db.get_scan(created.scan_id)
    report = service.db.get_report(created.scan_id)
    assert final.status == "completed"
    assert final.report_json_path.endswith(".json")
    assert report.summary_total == 1


def test_atomic_claim_prevents_duplicate_execution(tmp_path):
    runner = CountingScannerRunner()
    service = build_service(tmp_path, runner=runner)
    user = create_user(service)
    service.create_scan(user, ScanCreateRequest(target="https://example.com/once", requested_mode="quick"))

    claimed = service.db.claim_next_queued_scan()
    second_claim = service.db.claim_next_queued_scan()
    assert claimed is not None
    assert claimed.status == "running"
    assert second_claim is None
    assert runner.calls == 0

    completed = service.run_claimed_scan(claimed)
    assert completed.status == "completed"
    assert runner.calls == 1


def test_per_user_limit_skips_to_another_users_queued_scan(tmp_path):
    service = build_service(tmp_path, user_max_running_scans=1)
    user_a = create_user(service, "queue-a@example.com")
    user_b = create_user(service, "queue-b@example.com")

    first_a = service.create_scan(
        user_a,
        ScanCreateRequest(target="https://example.com/a-one", requested_mode="quick"),
    )
    second_a = service.create_scan(
        user_a,
        ScanCreateRequest(target="https://example.com/a-two", requested_mode="quick"),
    )
    first_b = service.create_scan(
        user_b,
        ScanCreateRequest(target="https://example.com/b-one", requested_mode="quick"),
    )

    claimed_a = service.db.claim_next_queued_scan()
    claimed_b = service.db.claim_next_queued_scan()
    blocked = service.db.claim_next_queued_scan()

    assert claimed_a.scan_id == first_a.scan_id
    assert claimed_b.scan_id == first_b.scan_id
    assert blocked is None
    assert service.db.get_scan(second_a.scan_id).status == "queued"
    assert service.db.count_running_scans(user_a.user_id) == 1


def test_global_limit_pauses_claims_when_capacity_is_full(tmp_path):
    service = build_service(tmp_path, user_max_running_scans=2, global_max_running_scans=1)
    user_a = create_user(service, "global-a@example.com")
    user_b = create_user(service, "global-b@example.com")
    first = service.create_scan(user_a, ScanCreateRequest(target="https://example.com/a", requested_mode="quick"))
    second = service.create_scan(user_b, ScanCreateRequest(target="https://example.com/b", requested_mode="quick"))

    claimed = service.db.claim_next_queued_scan()
    blocked = service.db.claim_next_queued_scan()

    assert claimed.scan_id == first.scan_id
    assert blocked is None
    assert service.db.get_scan(second.scan_id).status == "queued"


def test_concurrent_workers_do_not_duplicate_execution(tmp_path):
    runner = CountingScannerRunner()
    service = build_service(tmp_path, runner=runner, user_max_running_scans=5)
    user = create_user(service, "multi-worker@example.com")
    scan_ids = [
        service.create_scan(
            user,
            ScanCreateRequest(target=f"https://example.com/{index}", requested_mode="quick"),
        ).scan_id
        for index in range(5)
    ]

    services = [build_service(tmp_path, runner=runner, user_max_running_scans=5) for _ in range(5)]
    threads = [threading.Thread(target=worker.process_next_queued_scan) for worker in services]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert runner.calls == 5
    assert sorted(runner.scan_ids) == sorted(scan_ids)
    assert len(set(runner.scan_ids)) == 5
    assert all(service.db.get_scan(scan_id).status == "completed" for scan_id in scan_ids)


def test_two_workers_can_run_scans_in_parallel_when_allowed(tmp_path):
    runner = BlockingScannerRunner(expected_running=2)
    service = build_service(tmp_path, runner=runner, user_max_running_scans=2)
    user_a = create_user(service, "parallel-a@example.com")
    user_b = create_user(service, "parallel-b@example.com")
    scan_a = service.create_scan(user_a, ScanCreateRequest(target="https://example.com/a", requested_mode="quick"))
    scan_b = service.create_scan(user_b, ScanCreateRequest(target="https://example.com/b", requested_mode="quick"))

    worker_a = build_service(tmp_path, runner=runner, user_max_running_scans=2)
    worker_b = build_service(tmp_path, runner=runner, user_max_running_scans=2)
    threads = [
        threading.Thread(target=worker_a.process_next_queued_scan),
        threading.Thread(target=worker_b.process_next_queued_scan),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert runner.calls == 2
    assert runner.max_active == 2
    assert service.db.get_scan(scan_a.scan_id).status == "completed"
    assert service.db.get_scan(scan_b.scan_id).status == "completed"
