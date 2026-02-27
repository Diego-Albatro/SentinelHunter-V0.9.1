import threading
import uuid

from core.scanner import run_scan


class ScanController:

    def __init__(self):
        self.scans = {}
        self.lock = threading.Lock()

    def start_scan(self, target, mode="quick", profile=None):
        scan_id = str(uuid.uuid4())

        with self.lock:
            self.scans[scan_id] = {
                "status": "running",
                "progress": 0,
                "results": None,
                "error": None
            }

        thread = threading.Thread(
            target=self._worker,
            args=(scan_id, target, mode, profile),
            daemon=True
        )
        thread.start()

        return scan_id

    def _worker(self, scan_id, target, mode, profile):
        try:
            _, results = run_scan(target, profile=profile, mode=mode)

            with self.lock:
                self.scans[scan_id]["status"] = "completed"
                self.scans[scan_id]["progress"] = 100
                self.scans[scan_id]["results"] = results

        except Exception as e:
            with self.lock:
                self.scans[scan_id]["status"] = "failed"
                self.scans[scan_id]["error"] = str(e)
                self.scans[scan_id]["progress"] = 0

    def get_status(self, scan_id):
        with self.lock:
            return self.scans.get(scan_id)

    def get_results(self, scan_id):
        with self.lock:
            scan = self.scans.get(scan_id)
            if scan:
                return scan.get("results")
            return None