from __future__ import annotations

import argparse
import time
from typing import Optional

from app.main import AppDatabase, ReportStorage, Scan, ScanService, ScannerCLIRunner, Settings


def build_service(settings: Optional[Settings] = None) -> ScanService:
    settings = settings or Settings.from_env()
    db = AppDatabase(
        settings.database_path,
        free_scan_limit=settings.free_scan_limit,
        pro_scan_limit=settings.pro_scan_limit,
        scan_creation_throttle_seconds=settings.scan_creation_throttle_seconds,
        user_max_running_scans=settings.user_max_running_scans,
        global_max_running_scans=settings.global_max_running_scans,
    )
    db.initialize()
    storage = ReportStorage(settings.storage_root)
    runner = ScannerCLIRunner(
        project_root=settings.project_root,
        timeout_seconds=settings.scanner_timeout_seconds,
    )
    return ScanService(db=db, storage=storage, runner=runner, settings=settings)


def process_once(service: ScanService, recover_stale_after_seconds: Optional[int] = None) -> Optional[Scan]:
    if recover_stale_after_seconds is None:
        recover_stale_after_seconds = service.settings.worker_recover_after_seconds
    if recover_stale_after_seconds:
        service.db.fail_stale_running_scans(recover_stale_after_seconds)
    return service.process_next_queued_scan()


def run_worker(
    service: ScanService,
    poll_interval_seconds: Optional[float] = None,
    recover_stale_after_seconds: Optional[int] = None,
    once: bool = False,
) -> None:
    poll_interval = (
        service.settings.worker_poll_interval_seconds
        if poll_interval_seconds is None
        else max(0.1, float(poll_interval_seconds))
    )

    while True:
        processed = process_once(service, recover_stale_after_seconds=recover_stale_after_seconds)
        if once:
            return
        if processed is None:
            time.sleep(poll_interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the local SentinelHunter scan worker.")
    parser.add_argument("--once", action="store_true", help="Process at most one queued scan and exit")
    parser.add_argument(
        "--poll-interval-seconds",
        type=float,
        help="Seconds to wait between empty queue polls",
    )
    parser.add_argument(
        "--recover-stale-after-seconds",
        type=int,
        help="Mark running scans failed when they exceed this age; set 0 to disable",
    )
    args = parser.parse_args()

    service = build_service()
    run_worker(
        service,
        poll_interval_seconds=args.poll_interval_seconds,
        recover_stale_after_seconds=args.recover_stale_after_seconds,
        once=args.once,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
