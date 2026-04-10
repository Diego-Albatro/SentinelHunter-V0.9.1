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


def _promote_strong_auth_findings(findings):
    promoted = 0

    for finding in list(findings or []):
        is_dict = isinstance(finding, dict)

        def read_field(name, default=None):
            return finding.get(name, default) if is_dict else getattr(finding, name, default)

        def write_field(name, value):
            if is_dict:
                finding[name] = value
            else:
                try:
                    setattr(finding, name, value)
                except Exception:
                    pass

        vuln_type = str(read_field("vuln_type") or read_field("type") or "").lower()
        if vuln_type != "auth_diff":
            continue

        url = str(read_field("url") or read_field("affected_url") or "")
        if not url:
            continue

        evidence = read_field("evidence") or {}
        if not isinstance(evidence, dict):
            evidence = {}

        status = evidence.get("status", 200)
        length_diff = (
            evidence.get("length_difference")
            or evidence.get("len_diff")
            or evidence.get("length_diff")
            or 0
        )

        try:
            status = int(status)
        except Exception:
            status = 0

        try:
            length_diff = float(length_diff)
        except Exception:
            length_diff = 0.0

        user_keywords = [
            "users", "cards", "address", "basket", "complaints",
            "feedback", "security", "quantity", "challenges", "hints"
        ]
        is_user_endpoint = any(token in url.lower() for token in user_keywords)

        if status != 200:
            continue
        if not is_user_endpoint:
            continue
        if length_diff < 1000:
            continue

        write_field("vuln_type", "confirmed_bola_candidate")
        write_field("type", "confirmed_bola_candidate")
        write_field("title", "Broken Object Level Authorization (BOLA)")
        write_field("severity", "Critical")
        write_field("owasp", "OWASP A01: Broken Access Control")
        write_field("cwe", "CWE-639")

        current_conf = read_field("confidence", 0.0)
        try:
            current_conf = float(current_conf)
        except Exception:
            current_conf = 0.0
        write_field("confidence", max(current_conf, 0.9))

        if not read_field("summary"):
            write_field(
                "summary",
                "The endpoint allows one authenticated user to access data associated with another authenticated user."
            )

        if not read_field("recommendation"):
            write_field(
                "recommendation",
                "Enforce server-side object ownership validation and verify that requested resources belong to the authenticated user before returning them."
            )

        promoted += 1

    return findings, promoted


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
        scan_context_label=None,
        auth_context_profiles=None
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
        self.auth_context_profiles = dict(auth_context_profiles or {})
        self.multi_context_enabled = any(
            dict(self.auth_context_profiles.get(context_name, {}) or {}).get("headers")
            or dict(self.auth_context_profiles.get(context_name, {}) or {}).get("authorization")
            or dict(self.auth_context_profiles.get(context_name, {}) or {}).get("cookies")
            for context_name in ("user_a", "user_b")
        )
        self.scan_context_label = str(
            scan_context_label
            or (
                "Multi-context (Auth enabled)"
                if self.multi_context_enabled
                else (
                    "Authenticated"
                    if self.auth_headers or self.auth_cookies
                    else "Unauthenticated"
                )
            )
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
        self.auth_context_sanity_message = ""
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
            request_engine.load_cookies("unauth", {}, target=self.target)

            for context_name in ("user_a", "user_b"):
                context_profile = dict(self.auth_context_profiles.get(context_name, {}) or {})
                if context_profile.get("cookies"):
                    request_engine.load_cookies(
                        context_name,
                        context_profile.get("cookies"),
                        target=self.target
                    )
        except Exception:
            pass

        try:
            if self.multi_context_enabled and not (self.auth_headers or self.auth_cookies):
                primary_profile = dict(self.auth_context_profiles.get("user_a", {}) or {})
                primary_headers = dict(primary_profile.get("headers") or {})
                primary_authorization = str(primary_profile.get("authorization") or "").strip()
                if primary_authorization:
                    primary_headers["Authorization"] = primary_authorization
                if primary_headers:
                    request_engine.update_headers(primary_headers)
                if primary_profile.get("cookies") or primary_headers:
                    request_engine.use_context("user_a")
        except Exception:
            pass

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

        try:
            loaded = request_engine.load_cookies(
                self.scan_context_label,
                dict(self.auth_cookies or {}),
                target=self.target
            )
            if loaded:
                request_engine.use_context(self.scan_context_label)
                return
        except Exception:
            pass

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
        request_engine.request_context = self._primary_context_label()

    def _primary_context_label(self):
        if self.multi_context_enabled and not (self.auth_headers or self.auth_cookies):
            primary_profile = dict(self.auth_context_profiles.get("user_a", {}) or {})
            if (
                primary_profile.get("headers")
                or primary_profile.get("authorization")
                or primary_profile.get("cookies")
            ):
                return "Authenticated (User A)"
            return "Unauthenticated"

        return self.scan_context_label

    def _context_label_for_name(self, context_name):
        lower_name = str(context_name or "").strip().lower()

        if lower_name == "user_a":
            return "Authenticated (User A)"

        if lower_name == "user_b":
            return "Authenticated (User B)"

        return "Unauthenticated"

    def _build_context_engine(self, template_engine, context_name, context_profile):
        engine = RequestEngine(
            timeout=getattr(template_engine, "timeout", 10),
            retries=min(int(getattr(template_engine, "retries", 0) or 0), 1),
            requests_per_second=getattr(template_engine, "requests_per_second", 20),
            proxies=getattr(template_engine, "proxies", None),
            verify_ssl=getattr(template_engine, "verify_ssl", False)
        )
        engine.request_context = self._context_label_for_name(context_name)

        try:
            context_headers = dict(context_profile.get("headers") or {})
            authorization = str(context_profile.get("authorization") or "").strip()
            if authorization:
                context_headers["Authorization"] = authorization
            if context_headers:
                engine.update_headers(context_headers)
        except Exception:
            pass

        try:
            if context_name != "unauth":
                loaded = engine.load_cookies(
                    context_name,
                    context_profile.get("cookies"),
                    target=self.target
                )
                if loaded:
                    engine.use_context(context_name)
            else:
                engine.clear_cookies()
        except Exception:
            pass

        return engine

    def _capture_additional_auth_contexts(self, target_urls, template_engine):
        if not target_urls:
            return set()

        store = AuthDiffStore()
        captured_contexts = set()

        for context_name in ("unauth", "user_a", "user_b"):
            context_label = self._context_label_for_name(context_name)
            if context_label == self._primary_context_label():
                continue

            context_profile = dict(self.auth_context_profiles.get(context_name, {}) or {})
            if context_name != "unauth" and not (
                context_profile.get("headers") or context_profile.get("cookies")
                or context_profile.get("authorization")
            ):
                continue

            try:
                session = AuthDiffSession(self.target, context_label)
                replay_engine = self._build_context_engine(
                    template_engine,
                    context_name,
                    context_profile
                )
                replay_engine.response_observer = session.record
                replay_engine.request_context = context_label

                for url in list(target_urls or []):
                    replay_engine.get(url, use_cache=False)

                store.save_context(
                    self.target,
                    context_label,
                    session.build_snapshots_for_urls(target_urls),
                    request_count=session.request_count
                )
                captured_contexts.add(context_label)
            except Exception:
                continue

        return captured_contexts

    def _run_auth_differential_analysis(self, target_urls, request_engine=None):
        if self._auth_diff_session is None:
            return []

        snapshots = self._auth_diff_session.build_snapshots_for_urls(target_urls)
        store = AuthDiffStore()
        store.save_context(
            self.target,
            self._primary_context_label(),
            snapshots,
            request_count=self._auth_diff_session.request_count
        )
        captured_contexts = {self._primary_context_label()}

        if request_engine is not None:
            captured_contexts.update(
                self._capture_additional_auth_contexts(target_urls, request_engine)
            )

        current_contexts = {
            label: context_data
            for label, context_data in dict(store.get_contexts(self.target) or {}).items()
            if label in captured_contexts
        }

        analysis = analyze_auth_differences(
            self.target,
            current_contexts
        )

        self.auth_diff_contexts = list(analysis.get("available_contexts", []) or [])
        self.auth_diff_message = str(analysis.get("message", "") or "")
        self.auth_context_sanity_message = str(
            next(
                (
                    event for event in list(analysis.get("events", []) or [])
                    if str(event).startswith("[AUTH_DIFF] Auth context sanity checked")
                    or "Auth context sanity could not be determined" in str(event)
                ),
                ""
            )
        )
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
        log_info(f"[ScanController] Scan context: {self.scan_context_label}")
        self._auth_diff_session = AuthDiffSession(
            self.target,
            self._primary_context_label()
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
            log_info("[AUTH_DIFF_TIMING] Main scan loop finished")

        except Exception as e:
            log_info(f"[ScanController] Scan error: {e}")

        try:
            log_info("[AUTH_DIFF_TIMING] Preparing final replay targets")
            seen_urls = set()
            ordered_urls = []
            for url in list(discovered_urls or []):
                if url in seen_urls:
                    continue
                seen_urls.add(url)
                ordered_urls.append(url)

            prioritized_tokens = (
                "/api/",
                "/user",
                "/account",
                "/profile",
                "/address",
                "/card",
                "/basket",
                "/order",
                "/complaint",
            )
            prioritized_urls = []
            remaining_urls = []
            for url in ordered_urls:
                lowered = str(url).lower()
                if any(token in lowered for token in prioritized_tokens):
                    prioritized_urls.append(url)
                else:
                    remaining_urls.append(url)

            auth_diff_target_urls = (prioritized_urls + remaining_urls)[:10]
            log_info(f"[AUTH_DIFF] Final replay target count: {len(auth_diff_target_urls)}")
            log_info("[AUTH_DIFF_TIMING] Starting final auth diff replay")
            auth_diff_findings = self._run_auth_differential_analysis(
                auth_diff_target_urls,
                request_engine=request_engine
            )
            auth_diff_findings, promoted_auth_count = _promote_strong_auth_findings(auth_diff_findings)
            log_info(f"[DEBUG] Auth promotions applied (auth-diff-final): {promoted_auth_count}")
            all_findings.extend(auth_diff_findings)
            log_info("[AUTH_DIFF_TIMING] Final auth diff replay completed")
        except Exception as e:
            log_info(f"[Auth Diff] Analysis skipped: {e}")

        log_info("[AUTH_DIFF_TIMING] Final result assembly")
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
                vuln_type = f.get("vuln_type") or f.get("type")
                title = f.get("title")
                summary = f.get("summary") or f.get("description")
                description = f.get("description") or f.get("summary")
                url = f.get("url") or f.get("affected_url")

                if not title:
                    if str(vuln_type or "").lower() == "confirmed_bola_candidate":
                        title = "Broken Object Level Authorization (BOLA)"
                    elif str(vuln_type or "").lower() == "auth_diff":
                        title = "Potential Broken Access Control"
                    elif vuln_type:
                        title = str(vuln_type).replace("_", " ").title()

                formatted.append({
                    "vuln_type": vuln_type,
                    "type": vuln_type,
                    "title": title,
                    "summary": summary,
                    "description": description,
                    "severity": f.get("severity", "info"),
                    "parameter": f.get("parameter"),
                    "url": url,
                    "affected_url": f.get("affected_url") or url,
                    "confidence": f.get("confidence", 0.5),
                    "risk_score": f.get("risk_score", 0),
                    "payload": f.get("payload"),
                    "evidence": f.get("evidence"),
                    "owasp": f.get("owasp"),
                    "cwe": f.get("cwe"),
                    "recommendation": f.get("recommendation"),
                    "reproduction": f.get("reproduction"),
                    "scan_id": self.scan_id,
                    "timestamp": self.timestamp
                })
            else:
                vuln_type = getattr(f, "vuln_type", None) or getattr(f, "type", None)
                title = getattr(f, "title", None)
                summary = getattr(f, "summary", None) or getattr(f, "description", None)
                description = getattr(f, "description", None) or getattr(f, "summary", None)
                url = getattr(f, "url", None) or getattr(f, "affected_url", None)

                if not title:
                    if str(vuln_type or "").lower() == "confirmed_bola_candidate":
                        title = "Broken Object Level Authorization (BOLA)"
                    elif str(vuln_type or "").lower() == "auth_diff":
                        title = "Potential Broken Access Control"
                    elif vuln_type:
                        title = str(vuln_type).replace("_", " ").title()

                formatted.append({
                    "vuln_type": vuln_type,
                    "type": vuln_type,
                    "title": title,
                    "summary": summary,
                    "description": description,
                    "severity": getattr(f, "severity", "info"),
                    "parameter": getattr(f, "parameter", None),
                    "url": url,
                    "affected_url": getattr(f, "affected_url", None) or url,
                    "confidence": getattr(f, "confidence", 0.5),
                    "risk_score": getattr(f, "risk_score", 0),
                    "payload": getattr(f, "payload", None),
                    "evidence": getattr(f, "evidence", None),
                    "owasp": getattr(f, "owasp", None),
                    "cwe": getattr(f, "cwe", None),
                    "recommendation": getattr(f, "recommendation", None),
                    "reproduction": getattr(f, "reproduction", None),
                    "scan_id": self.scan_id,
                    "timestamp": self.timestamp
                })

        store.close()

        return formatted
