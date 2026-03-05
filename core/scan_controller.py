import uuid
import threading
from datetime import datetime, timezone
import time

from core.cancel import CancellationToken
from core.stage_engine import Stage, StageEngine
from core.request_engine import RequestEngine
from core.crawler import run_crawler
from core.scope import ScopeController
from core.result_store import ResultStore
from core.logger import log_info

from core.stages.passive_stage import PassiveStage
from core.stages.active_stage import ActiveStage
from core.stages.enrichment_stage import EnrichmentStage

from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm


class ScanController:

    def __init__(self, target, profile=None, mode="quick", no_crawl=False, verify_ssl=False, cli_mode=False):

        self.profile = profile
        self.mode = mode.lower()
        self.no_crawl = no_crawl
        self.target = target
        self.verify_ssl = verify_ssl
        self.cli_mode = cli_mode

        self._completed_urls = 0
        self._total_urls = 0

        self.scan_id = str(uuid.uuid4())
        self.timestamp = datetime.now(timezone.utc).isoformat()

        self.cancel_token = CancellationToken()

        self.progress = 0
        self.status = "initialized"
        self.results = []

        self._lock = threading.Lock()
        self._thread = None

        # Adaptive timeout storage
        self._adaptive_passive_timeout = 30
        self._adaptive_active_timeout = 180

    # ---------------------------------------------------------

    def start(self):

        if self._thread and self._thread.is_alive():
            return

        self._thread = threading.Thread(target=self.run)
        self._thread.daemon = True
        self._thread.start()

    def is_running(self):
        return self._thread and self._thread.is_alive()

    def join(self):

        if self._thread:
            self._thread.join()

    # ---------------------------------------------------------

    def cancel(self):

        log_info(f"[ScanController] Cancelling scan {self.scan_id}")
        self.cancel_token.cancel()

        with self._lock:
            self.status = "cancelled"

    def get_status(self):

        with self._lock:
            return {
                "scan_id": self.scan_id,
                "status": self.status,
                "progress": self.progress
            }

    def get_results(self):
        return self.results

    # ---------------------------------------------------------

    def run(self):

        with self._lock:
            self.status = "running"

        # -----------------------------------------------------
        # Baseline latency measurement
        # -----------------------------------------------------

        temp_engine = RequestEngine(
            timeout=10,
            retries=0,
            requests_per_second=2,
            proxies=None,
            verify_ssl=self.verify_ssl
        )

        try:

            samples = []

            for _ in range(3):

                start = time.time()
                temp_engine.get(self.target)
                samples.append(time.time() - start)

            avg_latency = sum(samples) / len(samples) if samples else 1.0

        except Exception:
            avg_latency = 1.0

        # -----------------------------------------------------
        # Adaptive request scaling
        # -----------------------------------------------------

        if avg_latency < 0.5:
            rps = 5
            retries = 2

        elif avg_latency < 1.0:
            rps = 4
            retries = 2

        elif avg_latency < 2.0:
            rps = 3
            retries = 1

        else:
            rps = 2
            retries = 0

        # -----------------------------------------------------
        # Main RequestEngine
        # -----------------------------------------------------

        request_engine = RequestEngine(
            timeout=10,
            retries=retries,
            requests_per_second=rps,
            proxies=None,
            verify_ssl=self.verify_ssl
        )

        # -----------------------------------------------------
        # Second latency measurement for timeout scaling
        # -----------------------------------------------------

        try:

            samples = []

            for _ in range(3):

                start = time.time()
                request_engine.get(self.target)
                samples.append(time.time() - start)

            avg_latency = sum(samples) / len(samples) if samples else 1.0

        except Exception:
            avg_latency = 1.0

        # -----------------------------------------------------
        # Adaptive timeout scaling
        # -----------------------------------------------------

        if avg_latency < 0.5:

            self._adaptive_passive_timeout = 30
            self._adaptive_active_timeout = 180

        elif avg_latency < 1.0:

            self._adaptive_passive_timeout = 45
            self._adaptive_active_timeout = 240

        elif avg_latency < 2.0:

            self._adaptive_passive_timeout = 60
            self._adaptive_active_timeout = 300

        else:

            self._adaptive_passive_timeout = 90
            self._adaptive_active_timeout = 360

        # -----------------------------------------------------

        crawl_depth = self._resolve_depth()

        scope_controller = ScopeController(
            base_target=self.target,
            allow_subdomains=True
        )

        if self.no_crawl:

            discovered_urls = [self.target]

        else:

            discovered_urls = run_crawler(
                base_url=self.target,
                depth=crawl_depth,
                session=request_engine.session,
                scope_controller=scope_controller
            )

            if not discovered_urls:
                discovered_urls = [self.target]

        self._total_urls = len(discovered_urls)

        stages = self._build_stages()
        engine = StageEngine(stages)

        all_findings = []

        try:

            def scan_url(url):

                log_info(f"[ScanController] Scanning: {url}")

                return engine.run(
                    url,
                    self.profile,
                    request_engine,
                    progress_callback=self._progress_callback,
                    cancel_token=self.cancel_token
                )

            worker_count = min(8, max(2, len(discovered_urls) // 2))

            if self.cli_mode:

                # Sequential scanning (clean CLI output)

                for url in tqdm(discovered_urls, desc="Scanning URLs", unit="url"):

                    findings = scan_url(url)

                    if findings:
                        all_findings.extend(findings)
                        print(f"[+] Vulnerabilities found: {len(all_findings)}")

            else:

                # Parallel scanning (fast for automation/API)

                with ThreadPoolExecutor(max_workers=worker_count) as executor:

                    futures = [executor.submit(scan_url, url) for url in discovered_urls]

                    for future in tqdm(futures, desc="Scanning URLs", unit="url"):

                        findings = future.result()

                        if findings:
                            all_findings.extend(findings)
                            print(f"[+] Vulnerabilities found: {len(all_findings)}")

        except Exception as e:
            log_info(f"[ScanController] Scan error: {e}")

        self.results = self._finalize(all_findings)

        with self._lock:

            if self.status != "cancelled":
                self.status = "completed"

        log_info(f"Scan completed: {self.scan_id}")

        return self.scan_id, self.results

    # ---------------------------------------------------------

    def _resolve_depth(self):

        if self.mode == "deep":
            return 4

        elif self.mode == "balanced":
            return 2

        return 1

    def _build_stages(self):

        passive = PassiveStage(mode=self.mode)

        active = ActiveStage(
            attacker_host="test.loopteck.com",
            mode=self.mode
        )

        enrichment = EnrichmentStage()

        return [

            Stage(
                "Passive Analysis",
                30,
                passive.execute,
                timeout=self._adaptive_passive_timeout
            ),

            Stage(
                "Active Scanning",
                50,
                active.execute,
                timeout=self._adaptive_active_timeout
            ),

            Stage(
                "Enrichment",
                20,
                enrichment.execute
            )
        ]

    def _progress_callback(self, stage_name, total_percent):

        with self._lock:

            if total_percent == 100:
                self._completed_urls += 1

        self.progress = int((self._completed_urls / self._total_urls) * 100)

        log_info(f"[Progress] {stage_name} -> {total_percent}%")

    def _finalize(self, findings):

        deduplicated = []
        seen = set()

        for f in findings:

            key = getattr(f, "fingerprint", (f.vuln_type, f.parameter, f.url))

            if key not in seen:
                seen.add(key)
                deduplicated.append(f)

        store = ResultStore()
        store.store(deduplicated)

        formatted = []

        for f in deduplicated:

            formatted.append({
                "type": f.vuln_type,
                "severity": f.severity,
                "parameter": f.parameter,
                "url": f.url,
                "confidence": f.confidence,
                "risk_score": f.risk_score,
                "scan_id": self.scan_id,
                "timestamp": self.timestamp
            })

        store.close()

        return formatted