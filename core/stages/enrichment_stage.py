import threading
import time
from urllib.parse import urlparse

from core.modules.cookie_flags import CookieFlagsModule
from core.modules.auth_posture import AuthPostureModule
from core.modules.client_token_posture import ClientTokenPostureModule
from core.modules.csrf_posture import CSRFPostureModule
from core.modules.cors_module import CORSModule
from core.modules.file_upload_posture import FileUploadPostureModule
from core.modules.graphql_openapi_posture import GraphQLOpenAPIPostureModule
from core.modules.js_exposure_posture import JSExposurePostureModule
from core.modules.prompt_injection_posture import PromptInjectionPostureModule
from core.modules.race_condition_posture import RaceConditionPostureModule
from core.modules.security_headers import SecurityHeadersModule
from core.logger import log_info
from core.stages.passive_stage import PassiveStage


class EnrichmentStage:
    STAGE_BUDGET_SECONDS = 26
    BALANCED_URL_TIME_CAP_SECONDS = 8
    SUBCHECK_TIMEOUT_PADDING = 2
    MIN_SUBCHECK_TIMEOUT_SECONDS = 6
    STATIC_EXTENSIONS = (
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
        ".map", ".webp", ".mp4", ".mp3", ".pdf"
    )

    def __init__(self, mode="quick"):
        self.mode = mode

    def _is_static_target(self, target):
        path = str(getattr(urlparse(target), "path", "") or "").lower()
        return path.endswith(self.STATIC_EXTENSIONS)

    def _is_primary_target(self, profile, target):
        primary_target = str(getattr(profile, "target", "") or "").rstrip("/")
        current_target = str(target or "").rstrip("/")
        return not primary_target or current_target == primary_target

    def _get_cached_baseline_response(self, profile, target):
        baseline_map = getattr(profile, "_baseline_responses_by_url", {}) or {}
        cached = baseline_map.get(target)
        return cached if isinstance(cached, dict) else None

    def _selected_groups(self, profile):
        groups = getattr(profile, "selected_feature_groups", None)
        if not groups:
            return None

        return {str(group).lower() for group in groups}

    def _group_enabled(self, profile, group_name):
        selected_groups = self._selected_groups(profile)
        if selected_groups is None:
            return True

        return group_name in selected_groups

    def _log_group_selection_once(self, profile):
        if getattr(profile, "_feature_group_selection_logged", False):
            return

        profile._feature_group_selection_logged = True
        selected_groups = self._selected_groups(profile)

        if selected_groups is None:
            log_info("[Enrichment] Feature groups: default")
            return

        ordered_groups = [
            group for group in ("auth", "misconfig", "api", "client", "advanced")
            if group in selected_groups
        ]

        log_info(
            "[Enrichment] Feature groups: "
            + (",".join(ordered_groups) if ordered_groups else "none")
        )

    def _clone_request_engine(self, request_engine):
        try:
            return request_engine.clone()
        except Exception:
            return request_engine

    def _extend_profile_list(self, profile, attribute_name, values):
        normalized_values = list(values or [])
        if not normalized_values:
            return

        if not hasattr(profile, attribute_name):
            setattr(profile, attribute_name, [])

        getattr(profile, attribute_name).extend(normalized_values)

    def _merge_endpoint_cache(self, endpoints):
        normalized_endpoints = list(endpoints or [])
        if not normalized_endpoints:
            return

        if not hasattr(PassiveStage, "_endpoint_cache"):
            PassiveStage._endpoint_cache = set()

        PassiveStage._endpoint_cache.update(normalized_endpoints)

    def _shared_result_buckets(self, profile):
        if not hasattr(profile, "_completed_enrichment_findings_by_url"):
            profile._completed_enrichment_findings_by_url = {}

        if not hasattr(profile, "_completed_enrichment_fingerprints_by_url"):
            profile._completed_enrichment_fingerprints_by_url = {}

        return (
            profile._completed_enrichment_findings_by_url,
            profile._completed_enrichment_fingerprints_by_url
        )

    def _reset_completed_findings(self, profile, target):
        findings_by_url, fingerprints_by_url = self._shared_result_buckets(profile)
        findings_by_url[target] = []
        fingerprints_by_url[target] = set()

    def _record_completed_findings(self, profile, target, new_findings):
        findings_by_url, fingerprints_by_url = self._shared_result_buckets(profile)
        completed_findings = findings_by_url.setdefault(target, [])
        seen_fingerprints = fingerprints_by_url.setdefault(target, set())

        for finding in list(new_findings or []):
            if finding is None:
                continue

            fingerprint = getattr(finding, "fingerprint", None)

            if fingerprint and fingerprint in seen_fingerprints:
                continue

            if fingerprint:
                seen_fingerprints.add(fingerprint)

            completed_findings.append(finding)

    def _get_completed_findings(self, profile, target):
        findings_by_url, _ = self._shared_result_buckets(profile)
        return list(findings_by_url.get(target, []))

    def _log_timeout_preservation(self, profile, target):
        completed_count = len(self._get_completed_findings(profile, target))
        log_info("[Enrichment] Time cap reached for URL, moving on")
        log_info(f"[Enrichment] Preserving completed enrichment findings: {completed_count}")

    def _run_with_timeout(self, func, timeout):
        result_container = {"result": None, "error": None}
        finished_event = threading.Event()

        def target():
            try:
                result_container["result"] = func()
            except Exception as exc:
                result_container["error"] = exc
            finally:
                finished_event.set()

        thread = threading.Thread(target=target)
        thread.daemon = True
        thread.start()

        finished = finished_event.wait(timeout)

        if not finished:
            return None, TimeoutError("Enrichment sub-check timeout")

        return result_container["result"], result_container["error"]

    def _execute_subcheck(
        self,
        name,
        func,
        stage_started_at,
        completed_findings,
        default_timeout,
        stage_budget_seconds
    ):
        remaining_budget = stage_budget_seconds - (time.monotonic() - stage_started_at)

        if remaining_budget <= 0:
            log_info(f"[Enrichment] Sub-check skipped: {name}")
            return None, "budget_exhausted"

        timeout = max(0.1, min(default_timeout, remaining_budget))
        result, error = self._run_with_timeout(func, timeout)

        if isinstance(error, TimeoutError):
            log_info(f"[Enrichment] Sub-check timed out: {name}")
            return None, "timed_out"

        if error:
            log_info(f"[Enrichment] Sub-check failed: {name}: {error}")
            log_info(f"[Enrichment] Preserving completed enrichment findings: {completed_findings}")
            return None, "failed"

        return result or {}, "completed"

    def execute(self, target, profile, request_engine):
        findings = []
        if self.mode == "balanced" and self._is_static_target(target):
            return findings

        stage_started_at = time.monotonic()
        stage_budget_seconds = (
            self.BALANCED_URL_TIME_CAP_SECONDS
            if self.mode == "balanced"
            else self.STAGE_BUDGET_SECONDS
        )
        default_subcheck_timeout = max(
            self.MIN_SUBCHECK_TIMEOUT_SECONDS,
            float(getattr(request_engine, "timeout", 10) or 10) + self.SUBCHECK_TIMEOUT_PADDING
        )
        default_subcheck_timeout = min(default_subcheck_timeout, stage_budget_seconds)
        self._reset_completed_findings(profile, target)

        def preserved_findings_on_timeout(status):
            if status not in {"budget_exhausted", "timed_out"}:
                return None

            self._log_timeout_preservation(profile, target)
            return self._get_completed_findings(profile, target)

        try:
            self._log_group_selection_once(profile)

            if self._group_enabled(profile, "misconfig") and not getattr(profile, "_security_headers_checked", False):
                def run_security_headers():
                    engine = self._clone_request_engine(request_engine)
                    baseline_response = self._get_cached_baseline_response(profile, target)
                    return {
                        "findings": SecurityHeadersModule(engine).detect(
                            target,
                            baseline_response=baseline_response
                        ) or []
                    }

                result, status = self._execute_subcheck(
                    "security_headers",
                    run_security_headers,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._security_headers_checked = True
                    security_header_findings = result.get("findings", [])
                    findings.extend(security_header_findings)
                    self._record_completed_findings(profile, target, security_header_findings)

                    if security_header_findings:
                        log_info(f"[Enrichment] Security header findings: {len(security_header_findings)}")

            if (
                self._group_enabled(profile, "api")
                and not getattr(profile, "_api_schema_posture_checked", False)
                and self._is_primary_target(profile, target)
            ):
                def run_api_schema():
                    engine = self._clone_request_engine(request_engine)
                    api_module = GraphQLOpenAPIPostureModule(engine)
                    js_endpoints = list(getattr(PassiveStage, "_endpoint_cache", set()) or [])
                    return {
                        "findings": api_module.detect(target, js_endpoints=js_endpoints) or [],
                        "api_surface_signals": getattr(api_module, "api_surface_signals", [])
                    }

                result, status = self._execute_subcheck(
                    "api_schema_posture",
                    run_api_schema,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._api_schema_posture_checked = True
                    api_findings = result.get("findings", [])
                    findings.extend(api_findings)
                    self._record_completed_findings(profile, target, api_findings)
                    self._extend_profile_list(
                        profile,
                        "api_surface_signals",
                        result.get("api_surface_signals", [])
                    )

                    if api_findings:
                        log_info(f"[Enrichment] API schema findings: {len(api_findings)}")

            if self._group_enabled(profile, "misconfig") and not getattr(profile, "_cors_posture_checked", False):
                def run_cors_posture():
                    engine = self._clone_request_engine(request_engine)
                    return {
                        "findings": CORSModule(engine).detect(target) or []
                    }

                result, status = self._execute_subcheck(
                    "cors_posture",
                    run_cors_posture,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._cors_posture_checked = True
                    cors_findings = result.get("findings", [])
                    findings.extend(cors_findings)
                    self._record_completed_findings(profile, target, cors_findings)

                    if cors_findings:
                        log_info(f"[Enrichment] CORS findings: {len(cors_findings)}")

            if self._group_enabled(profile, "misconfig") and not getattr(profile, "_cookie_flags_checked", False):
                def run_cookie_flags():
                    engine = self._clone_request_engine(request_engine)
                    return {
                        "findings": CookieFlagsModule(engine).detect(target) or []
                    }

                result, status = self._execute_subcheck(
                    "cookie_flags",
                    run_cookie_flags,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._cookie_flags_checked = True
                    cookie_findings = result.get("findings", [])
                    findings.extend(cookie_findings)
                    self._record_completed_findings(profile, target, cookie_findings)

                    if cookie_findings:
                        log_info(f"[Enrichment] Cookie flag findings: {len(cookie_findings)}")

            if self._group_enabled(profile, "auth") and not getattr(profile, "_auth_posture_checked", False):
                def run_auth_posture():
                    engine = self._clone_request_engine(request_engine)
                    auth_module = AuthPostureModule(engine)
                    return {
                        "findings": auth_module.detect(target) or [],
                        "auth_surface_signals": getattr(auth_module, "auth_surface_signals", [])
                    }

                result, status = self._execute_subcheck(
                    "auth_posture",
                    run_auth_posture,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._auth_posture_checked = True
                    auth_findings = result.get("findings", [])
                    findings.extend(auth_findings)
                    self._record_completed_findings(profile, target, auth_findings)
                    self._extend_profile_list(
                        profile,
                        "auth_surface_signals",
                        result.get("auth_surface_signals", [])
                    )

                    if auth_findings:
                        log_info(f"[Enrichment] Auth posture findings: {len(auth_findings)}")

            if self._group_enabled(profile, "auth") and not getattr(profile, "_csrf_posture_checked", False):
                def run_csrf_posture():
                    engine = self._clone_request_engine(request_engine)
                    csrf_module = CSRFPostureModule(engine)
                    return {
                        "findings": csrf_module.detect(target) or [],
                        "csrf_surface_signals": getattr(csrf_module, "csrf_surface_signals", [])
                    }

                result, status = self._execute_subcheck(
                    "csrf_posture",
                    run_csrf_posture,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._csrf_posture_checked = True
                    csrf_findings = result.get("findings", [])
                    findings.extend(csrf_findings)
                    self._record_completed_findings(profile, target, csrf_findings)
                    self._extend_profile_list(
                        profile,
                        "csrf_surface_signals",
                        result.get("csrf_surface_signals", [])
                    )

                    if csrf_findings:
                        log_info(f"[Enrichment] CSRF posture findings: {len(csrf_findings)}")

            if self._group_enabled(profile, "client") and not getattr(profile, "_js_exposure_checked", False):
                def run_js_exposure():
                    engine = self._clone_request_engine(request_engine)
                    js_module = JSExposurePostureModule(engine)
                    return {
                        "findings": js_module.detect(target) or [],
                        "js_surface_signals": getattr(js_module, "js_surface_signals", []),
                        "discovered_js_endpoints": list(getattr(js_module, "discovered_js_endpoints", []) or [])
                    }

                result, status = self._execute_subcheck(
                    "js_exposure",
                    run_js_exposure,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._js_exposure_checked = True
                    js_findings = result.get("findings", [])
                    findings.extend(js_findings)
                    self._record_completed_findings(profile, target, js_findings)
                    self._extend_profile_list(
                        profile,
                        "js_surface_signals",
                        result.get("js_surface_signals", [])
                    )
                    self._merge_endpoint_cache(result.get("discovered_js_endpoints", []))

                    if js_findings:
                        log_info(f"[Enrichment] JS exposure findings: {len(js_findings)}")

            if self._group_enabled(profile, "client") and not getattr(profile, "_client_token_posture_checked", False):
                def run_client_token_posture():
                    engine = self._clone_request_engine(request_engine)
                    return {
                        "findings": ClientTokenPostureModule(engine).detect(target) or []
                    }

                result, status = self._execute_subcheck(
                    "client_token_posture",
                    run_client_token_posture,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._client_token_posture_checked = True
                    client_token_findings = result.get("findings", [])
                    findings.extend(client_token_findings)
                    self._record_completed_findings(profile, target, client_token_findings)

                    if client_token_findings:
                        log_info(f"[Enrichment] Client-side token findings: {len(client_token_findings)}")

            if self._group_enabled(profile, "advanced") and not getattr(profile, "_file_upload_posture_checked", False):
                def run_file_upload_posture():
                    engine = self._clone_request_engine(request_engine)
                    upload_module = FileUploadPostureModule(engine)
                    return {
                        "findings": upload_module.detect(target) or [],
                        "upload_surface_signals": getattr(upload_module, "upload_surface_signals", [])
                    }

                result, status = self._execute_subcheck(
                    "file_upload_posture",
                    run_file_upload_posture,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._file_upload_posture_checked = True
                    upload_findings = result.get("findings", [])
                    findings.extend(upload_findings)
                    self._record_completed_findings(profile, target, upload_findings)
                    self._extend_profile_list(
                        profile,
                        "upload_surface_signals",
                        result.get("upload_surface_signals", [])
                    )

                    if upload_findings:
                        log_info(f"[Enrichment] File upload posture findings: {len(upload_findings)}")

            if self._group_enabled(profile, "advanced") and not getattr(profile, "_race_posture_checked", False):
                def run_race_posture():
                    engine = self._clone_request_engine(request_engine)
                    race_module = RaceConditionPostureModule(engine)
                    race_module.detect(target)
                    return {
                        "race_surface_signals": getattr(race_module, "race_surface_signals", [])
                    }

                result, status = self._execute_subcheck(
                    "race_condition_posture",
                    run_race_posture,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._race_posture_checked = True
                    self._extend_profile_list(
                        profile,
                        "race_surface_signals",
                        result.get("race_surface_signals", [])
                    )

            if self._group_enabled(profile, "advanced") and not getattr(profile, "_ai_prompt_checked", False):
                def run_ai_prompt_posture():
                    engine = self._clone_request_engine(request_engine)
                    ai_module = PromptInjectionPostureModule(engine)
                    js_endpoints = list(getattr(PassiveStage, "_endpoint_cache", set()) or [])
                    return {
                        "findings": ai_module.detect(target, js_endpoints=js_endpoints) or [],
                        "ai_surface_signals": getattr(ai_module, "ai_surface_signals", [])
                    }

                result, status = self._execute_subcheck(
                    "ai_prompt_posture",
                    run_ai_prompt_posture,
                    stage_started_at,
                    len(findings),
                    default_subcheck_timeout,
                    stage_budget_seconds
                )

                preserved = preserved_findings_on_timeout(status)
                if preserved is not None:
                    return preserved

                if status == "completed":
                    profile._ai_prompt_checked = True
                    ai_findings = result.get("findings", [])
                    findings.extend(ai_findings)
                    self._record_completed_findings(profile, target, ai_findings)
                    self._extend_profile_list(
                        profile,
                        "ai_surface_signals",
                        result.get("ai_surface_signals", [])
                    )

                    if ai_findings:
                        log_info(f"[Enrichment] AI prompt-injection findings: {len(ai_findings)}")

            return findings
        except Exception as e:
            log_info(f"[Enrichment] Enrichment checks failed: {e}")
            return findings
