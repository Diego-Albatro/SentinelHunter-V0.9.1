import uuid
from datetime import datetime, timezone

from core.stage_engine import Stage, StageEngine
from core.result_store import ResultStore
from core.request_engine import RequestEngine
from core.crawler import run_crawler
from core.scope import ScopeController
from core.logger import log_info
from core.cancel import CancellationToken, ScanCancelled

from core.stages.passive_stage import PassiveStage
from core.stages.active_stage import ActiveStage
from core.stages.enrichment_stage import EnrichmentStage


class ScanController:

    def __init__(self, target, profile=None, mode="quick", no_crawl=False):
        self.target = target
        self.profile = profile
        self.mode = mode.lower()
        self.no_crawl = no_crawl  # NEW

        self.scan_id = str(uuid.uuid4())
        self.timestamp = datetime.now(timezone.utc).isoformat()

        self.cancel_token = CancellationToken()

    # ==========================================================
    # MAIN RUN
    # ==========================================================

    def run(self):

        crawl_depth = 1
        if self.mode == "balanced":
            crawl_depth = 2
        elif self.mode == "deep":
            crawl_depth = 4

        request_engine = RequestEngine(
            timeout=10,
            retries=2,
            requests_per_second=5,
            proxies=None,
            verify_ssl=False
        )

        scope_controller = ScopeController(
            base_target=self.target,
            allow_subdomains=True
        )

        # ==========================================================
        # URL DISCOVERY (RESPECT NO-CRAWL)
        # ==========================================================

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

        passive = PassiveStage(mode=self.mode)

        active = ActiveStage(
            attacker_host="test.loopteck.com",
            mode=self.mode
        )

        enrichment = EnrichmentStage()

        stages = [
            Stage("Passive Analysis", 30, passive.execute, timeout=30),
            Stage("Active Scanning", 50, active.execute, timeout=180),
            Stage("Enrichment", 20, enrichment.execute, timeout=60)
        ]

        engine = StageEngine(stages)

        all_findings = []

        try:
            for url in discovered_urls:

                log_info(f"[ScanController] Scanning: {url}")

                findings = engine.run(
                    url,
                    self.profile,
                    request_engine,
                    cancel_token=self.cancel_token,
                    progress_callback=self._progress_callback
                )

                all_findings.extend(findings)

        except KeyboardInterrupt:
            log_info("[Cancel] Scan interrupted by user (Ctrl+C).")
            self.cancel_token.cancel()

        except ScanCancelled:
            log_info("[Cancel] Scan cancelled cleanly.")

        formatted = self._finalize(all_findings)

        log_info(f"Scan completed: {self.scan_id}")

        return self.scan_id, formatted

    # ==========================================================
    # PROGRESS CALLBACK
    # ==========================================================

    def _progress_callback(self, stage_name, total_percent):
        log_info(f"[Progress] {stage_name} -> {total_percent}%")

    # ==========================================================
    # FINALIZATION
    # ==========================================================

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