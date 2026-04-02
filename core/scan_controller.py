import uuid
import threading
from datetime import datetime, timezone
import time
from urllib.parse import urljoin, urlparse, urldefrag

from core.cancel import CancellationToken
from core.stage_engine import Stage, StageEngine
from core.request_engine import RequestEngine
from core.crawler import run_crawler
from core.scope import ScopeController
from core.auth_diff import AuthDiffSession, AuthDiffStore, analyze_auth_differences
from core.result_store import ResultStore
from core.logger import log_info

from core.stages.passive_stage import PassiveStage
from core.stages.active_stage import ActiveStage
from core.stages.enrichment_stage import EnrichmentStage
from core.adaptive_profile import AdaptiveScanProfile
from core.finding_normalizer import normalize_finding

MODE_URL_LIMITS = {
    "quick": 10,
    "balanced": 20,
    "deep": 35,
}


class ScanController:

    def __init__(
        self,
        target,
        profile=None,
        mode="quick",
        no_crawl=False,
        feature_groups=None,
        aggressive_ssrf=False,
        max_urls_override=None,
        auth_headers=None,
        auth_cookies=None,
        scan_context_label=None
    ):
        self.target = target
        self.profile = profile
        self.mode = mode.lower()
        self.no_crawl = no_crawl
        self.feature_groups = set(feature_groups) if feature_groups else None
        self.aggressive_ssrf = aggressive_ssrf
        self.max_urls_override = (
            int(max_urls_override)
            if max_urls_override is not None and int(max_urls_override) > 0
            else None
        )
        self.auth_headers = dict(auth_headers or {})
        self.auth_cookies = dict(auth_cookies or {})
        self.scan_context_label = str(
            scan_context_label
            or ("Authenticated" if self.auth_headers or self.auth_cookies else "Unauthenticated")
        )

        self.scan_id = str(uuid.uuid4())
        self.timestamp = datetime.now(timezone.utc).isoformat()

        self.cancel_token = CancellationToken()

        self.progress = 0
        self.status = "initialized"
        self.results = []
        self.discovered_urls = []
        self.selected_urls = []
        self.crawl_stats = {}
        self.auth_diff_contexts = []
        self.auth_diff_message = "Auth differential analysis requires multiple contexts"
        self.auth_diff_compared_endpoints = 0
        self._auth_diff_session = None

        self._lock = threading.Lock()
        self._thread = None

        self._adaptive_passive_timeout = 30
        self._adaptive_active_timeout = 180

        # Scan timer
        self._scan_start = None

    def _apply_auth_context(self, request_engine):
        if request_engine is None:
            return

        try:
            if self.auth_headers:
                request_engine.update_headers(dict(self.auth_headers))
        except Exception:
            pass

        if not self.auth_cookies:
            return

        try:
            parsed = urlparse(self.target)
            cookie_domain = parsed.hostname or parsed.netloc or None
        except Exception:
            cookie_domain = None

        for cookie_name, cookie_value in self.auth_cookies.items():
            try:
                if cookie_domain:
                    request_engine.session.cookies.set(
                        cookie_name,
                        cookie_value,
                        domain=cookie_domain
                    )
                else:
                    request_engine.session.cookies.set(cookie_name, cookie_value)
            except Exception:
                continue

    def _bind_auth_diff_observer(self, request_engine):
        if request_engine is None or self._auth_diff_session is None:
            return

        request_engine.response_observer = self._auth_diff_session.record
        request_engine.request_context = self.scan_context_label

    def _run_auth_differential_analysis(self, target_urls):
        if self._auth_diff_session is None:
            return []

        snapshots = self._auth_diff_session.build_snapshots_for_urls(target_urls)
        store = AuthDiffStore()
        store.save_context(
            self.target,
            self.scan_context_label,
            snapshots,
            request_count=self._auth_diff_session.request_count
        )

        analysis = analyze_auth_differences(
            self.target,
            store.get_contexts(self.target)
        )

        self.auth_diff_contexts = list(analysis.get("available_contexts", []) or [])
        self.auth_diff_message = str(analysis.get("message", "") or "")
        self.auth_diff_compared_endpoints = int(
            analysis.get("compared_endpoints", 0) or 0
        )

        for event in list(analysis.get("events", []) or []):
            log_info(event)

        return list(analysis.get("findings", []) or [])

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

        self._scan_start = time.time()

        with self._lock:
            self.status = "running"

        log_info(f"[ScanController] Starting scan {self.scan_id}")
        log_info(f"[ScanController] Target: {self.target}")
        log_info(f"[ScanController] Mode: {self.mode}")
        self._auth_diff_session = AuthDiffSession(
            self.target,
            self.scan_context_label
        )

        PassiveStage._endpoint_cache = set()
        ActiveStage._path_param_cache = {}

        # -----------------------------------------------------
        # Baseline latency measurement
        # -----------------------------------------------------

        temp_engine = RequestEngine(
            timeout=10,
            retries=0,
            requests_per_second=2,
            proxies=None,
            verify_ssl=False
        )
        self._apply_auth_context(temp_engine)
        self._bind_auth_diff_observer(temp_engine)

        try:
            samples = []
            log_info("[ScanController] Measuring baseline latency")

            for _ in range(1):
                start = time.time()
                temp_engine.get(self.target)
                samples.append(time.time() - start)

            avg_latency = sum(samples) / len(samples) if samples else 1.0

            log_info(f"[ScanController] Average latency: {round(avg_latency, 3)}s")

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

        log_info(f"[ScanController] Request scaling -> {rps} rps | retries={retries}")

        # -----------------------------------------------------

        request_engine = RequestEngine(
            timeout=10,
            retries=retries,
            requests_per_second=rps,
            proxies=None,
            verify_ssl=False
        )
        self._apply_auth_context(request_engine)
        self._bind_auth_diff_observer(request_engine)

        # -----------------------------------------------------
        # Initialize Adaptive Scan Profile (ONCE PER SCAN)
        # -----------------------------------------------------

        if self.profile is None:
            self.profile = AdaptiveScanProfile(
                request_engine,
                self.target,
                precomputed_avg_latency=avg_latency
            )

        try:
            self.profile.selected_feature_groups = (
                set(self.feature_groups) if self.feature_groups else None
            )
        except Exception:
            pass

        # -----------------------------------------------------
        # Reuse baseline latency for timeout scaling
        # -----------------------------------------------------

        # avg_latency already measured above and also passed into
        # AdaptiveScanProfile, so do not re-request the target here.

        # -----------------------------------------------------
        # Adaptive timeout scaling
        # -----------------------------------------------------

        if avg_latency < 0.5:
            self._adaptive_passive_timeout = 30
            self._adaptive_active_timeout = 120
        elif avg_latency < 1.0:
            self._adaptive_passive_timeout = 45
            self._adaptive_active_timeout = 180
        elif avg_latency < 2.0:
            self._adaptive_passive_timeout = 60
            self._adaptive_active_timeout = 240
        elif avg_latency < 5.0:
            self._adaptive_passive_timeout = 75
            self._adaptive_active_timeout = 300
        else:
            self._adaptive_passive_timeout = 90
            self._adaptive_active_timeout = 360

        log_info(
            f"[ScanController] Stage timeouts -> passive:{self._adaptive_passive_timeout}s active:{self._adaptive_active_timeout}s"
        )

        # -----------------------------------------------------

        if self.mode == "quick":
            crawl_depth = 1
        elif self.mode == "balanced":
            crawl_depth = 1
        else:
            crawl_depth = 1

        scope_controller = ScopeController(
            base_target=self.target,
            allow_subdomains=True
        )

        if self.no_crawl:
            log_info("[Crawler] Disabled by user")
            discovered_urls = [self.target]
            log_info("[Crawler] URLs discovered by crawler: 0")
            log_info("[Crawler] Effective URL list size: 1")

        else:
            log_info(f"[Crawler] Starting crawl (depth={crawl_depth})")

            mode_url_limit = self.max_urls_override or MODE_URL_LIMITS.get(
                self.mode,
                MODE_URL_LIMITS["balanced"]
            )

            discovered_urls, crawl_stats = run_crawler(
                base_url=self.target,
                depth=crawl_depth,
                max_urls=mode_url_limit,
                session=request_engine.session,
                request_engine=request_engine,
                scope_controller=scope_controller,
                return_stats=True,
                avg_latency=avg_latency
            )
            self.crawl_stats = dict(crawl_stats or {})

            if not discovered_urls:
                discovered_urls = [self.target]

            fetch_failures = int((crawl_stats or {}).get("fetch_failures", 0) or 0)

            if fetch_failures > 0:
                log_info(f"[Crawler] Fetch failures observed: {fetch_failures}")

            if len(discovered_urls) <= 1 and fetch_failures > 0:
                log_info("[Crawler] Fallback to seed URL only")
                discovered_urls = [self.target]

            log_info(f"[Crawler] URLs discovered by crawler: {len(discovered_urls)}")
            log_info(f"[Crawler] Effective URL list size: {len(discovered_urls)}")

        # =====================================================
        # JS ENDPOINT EXPANSION (SAFE ADDITIVE UPGRADE)
        # =====================================================

        try:
            if hasattr(PassiveStage, "_endpoint_cache"):
                endpoint_urls = []

                for ep in PassiveStage._endpoint_cache:
                    try:
                        full_url = urljoin(self.target, ep)
                        endpoint_urls.append(full_url)
                    except Exception:
                        pass

                if endpoint_urls:
                    log_info(f"[ScanController] JS endpoints added: {len(endpoint_urls)}")
                    discovered_urls.extend(endpoint_urls)

        except Exception:
            pass

        # =====================================================

        filtered_urls = []
        seen_urls = set()

        for candidate_url in discovered_urls:
            try:
                normalized_url, _ = urldefrag(candidate_url)

                if not normalized_url:
                    continue

                parsed_url = urlparse(normalized_url)

                if parsed_url.scheme not in ("http", "https"):
                    continue

                if not scope_controller.in_scope(normalized_url):
                    continue

                if normalized_url in seen_urls:
                    continue

                seen_urls.add(normalized_url)
                filtered_urls.append(normalized_url)

            except Exception:
                continue

        discovered_urls = filtered_urls
        self.discovered_urls = list(discovered_urls)

        # --------------------------------
        # MODE BASED URL LIMIT
        # --------------------------------

        total_discovered_before_trim = len(discovered_urls)
        url_limit = self.max_urls_override or MODE_URL_LIMITS.get(
            self.mode,
            MODE_URL_LIMITS["balanced"]
        )

        discovered_urls = discovered_urls[:url_limit]
        self.selected_urls = list(discovered_urls)

        try:
            self.profile.scan_url_batch_size = len(discovered_urls)
        except Exception:
            pass

        log_info(f"[ScanController] URLs discovered total: {total_discovered_before_trim}")
        log_info(f"[ScanController] URL limit for mode '{self.mode}': {url_limit}")
        log_info(f"[ScanController] URLs selected for scan: {len(discovered_urls)}")

        # -----------------------------------------------------

        stages = self._build_stages()
        log_info(f"[ScanController] Final URL batch size: {len(discovered_urls)}")
        engine = StageEngine(stages)

        all_findings = []

        try:
            total_urls = len(discovered_urls)

            for index, url in enumerate(discovered_urls, start=1):
                log_info(f"[ScanController] Scanning URL {index}/{total_urls}: {url}")

                findings = engine.run(
                    url,
                    self.profile,
                    request_engine,
                    progress_callback=self._progress_callback,
                    cancel_token=self.cancel_token
                )

                all_findings.extend(findings)

        except Exception as e:
            log_info(f"[ScanController] Scan error: {e}")

        try:
            all_findings.extend(
                self._run_auth_differential_analysis(discovered_urls)
            )
        except Exception as e:
            log_info(f"[Auth Diff] Analysis skipped: {e}")

        self.results = self._finalize(all_findings)

        with self._lock:
            if self.status != "cancelled":
                self.status = "completed"

        duration = round(time.time() - self._scan_start, 2)

        log_info(f"Scan completed: {self.scan_id}")
        log_info(f"[ScanController] Duration: {duration}s")
        log_info(f"[ScanController] Findings: {len(self.results)}")

        return self.scan_id, self.results

    # ---------------------------------------------------------

    def _resolve_depth(self):

        if self.mode == "deep":
            return 4
        elif self.mode == "balanced":
            return 2

        return 1

    # ---------------------------------------------------------

    def _build_stages(self):

        log_info("[ScanController] Initializing scan stages")

        passive = PassiveStage(mode=self.mode)

        active = ActiveStage(
            attacker_host="test.loopteck.com",
            mode=self.mode,
            aggressive_ssrf=self.aggressive_ssrf
        )

        enrichment = EnrichmentStage(mode=self.mode)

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

    # ---------------------------------------------------------

    def _progress_callback(self, stage_name, total_percent):

        with self._lock:
            self.progress = total_percent

        log_info(f"[Progress] {stage_name} -> {total_percent}%")

    # ---------------------------------------------------------

    def _finalize(self, findings):

        deduplicated = []
        seen = set()

        for f in findings:
            f = normalize_finding(f)

            if f is None:
                continue

            key = getattr(
                f,
                "fingerprint",
                (f.vuln_type, f.parameter, f.url)
            )

            if key not in seen:
                seen.add(key)
                deduplicated.append(f)

        store = ResultStore()
        store.store(deduplicated)

        formatted = []

        for f in deduplicated:
            if isinstance(f, dict):
                formatted.append({
                    "type": f.get("type"),
                    "severity": f.get("severity", "info"),
                    "parameter": f.get("parameter"),
                    "url": f.get("url"),
                    "confidence": f.get("confidence", 0.5),
                    "risk_score": f.get("risk_score", 0),
                    "payload": f.get("payload"),
                    "evidence": f.get("evidence"),
                    "scan_id": self.scan_id,
                    "timestamp": self.timestamp
                })
            else:
                formatted.append({
                    "type": f.vuln_type,
                    "severity": f.severity,
                    "parameter": f.parameter,
                    "url": f.url,
                    "confidence": f.confidence,
                    "risk_score": f.risk_score,
                    "payload": getattr(f, "payload", None),
                    "evidence": getattr(f, "evidence", None),
                    "scan_id": self.scan_id,
                    "timestamp": self.timestamp
                })

        store.close()

        return formatted
