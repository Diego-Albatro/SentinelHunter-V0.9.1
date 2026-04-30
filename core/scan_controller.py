import uuid
import threading
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import time
from urllib.parse import urljoin, urlparse, urldefrag

from core.cancel import CancellationToken
from core.stage_engine import Stage, StageEngine
from core.request_engine import RequestEngine
from core.crawler import run_crawler
from core.scope import ScopeController
from core.auth_diff import AuthDiffSession, AuthDiffStore, analyze_auth_differences
from core.access_bypass_validator import apply_auth_diff_false_positive_gate
from core.auth_context_preflight import (
    AUTH_PREFLIGHT_NOT_STRONG,
    auth_preflight_fields,
    evaluate_auth_preflight,
)
from core.license_gate import require_license_gate_verified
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

AUTH_DIFF_REPLAY_LIMITS = {
    "quick": 5,
    "balanced": 10,
    "deep": 20,
}
DEEP_CUSTOM_SMALL_URL_LIMIT = 10
DEEP_CUSTOM_SCAN_TIME_BUDGET_SECONDS = 600
DEEP_CUSTOM_PASSIVE_TIMEOUT_SECONDS = 20
DEEP_CUSTOM_ACTIVE_TIMEOUT_SECONDS = 60
DEEP_CUSTOM_ENRICHMENT_TIMEOUT_SECONDS = 20

AUTH_VALIDATION_FINDING_TYPES = {
    "auth_diff",
    "broken_access_control",
    "confirmed_bola_candidate",
    "idor",
    "idor_possible",
    "possible_idor",
}

REFLECTED_XSS_FINDING_TYPES = {"xss_reflected"}

AUTH_NOISE_MARKERS = {
    "cache_artifact",
    "cache_hit",
    "csrf_token_churn",
    "dynamic_content",
    "generic_diff",
    "random_dynamic_content",
    "reflected_marker_only",
    "session_noise",
    "timing_only",
    "unstable_response",
}

VALID_AUTH_CONTEXT_LABEL = "VALID_AUTH_CONTEXT"
WEAK_AUTH_CONTEXT_LABELS = {
    "INVALID_AUTH_CONTEXT",
    "UNSTABLE_AUTH_CONTEXT",
    "WEAK_AUTH_CONTEXT",
}
WEAK_AUTH_CONTEXT_VALIDATIONS = {
    "insufficient_auth_context",
    "insufficient_contexts",
    "insufficient_or_weak_auth_context",
    "weak_auth_context",
}

FAST_BASELINE_CRAWLER_COOLDOWN_SECONDS = 1.5
RATE_LIMITED_BASELINE_CRAWLER_COOLDOWN_SECONDS = 2.0


def _read_finding_field(finding, name, default=None):
    if isinstance(finding, dict):
        return finding.get(name, default)

    return getattr(finding, name, default)


def _write_finding_field(finding, name, value):
    if isinstance(finding, dict):
        finding[name] = value
        return

    try:
        setattr(finding, name, value)
    except Exception:
        pass


def _finding_evidence_dict(finding):
    evidence = _read_finding_field(finding, "evidence") or {}
    return evidence if isinstance(evidence, dict) else {}


def _to_float(value, default=0.0):
    try:
        return float(value)
    except Exception:
        return default


def _header_value(headers, name):
    expected = str(name).lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == expected:
            return value
    return None


def _parse_retry_after_seconds(value, reference_time=None):
    raw_value = str(value or "").strip()
    if not raw_value:
        return None

    try:
        return max(0.0, float(raw_value))
    except ValueError:
        pass

    try:
        retry_after_at = parsedate_to_datetime(raw_value)
        if retry_after_at.tzinfo is None:
            retry_after_at = retry_after_at.replace(tzinfo=timezone.utc)
        if reference_time is None:
            reference = datetime.now(timezone.utc)
        else:
            reference = datetime.fromtimestamp(reference_time, tz=timezone.utc)
        return max(0.0, (retry_after_at - reference).total_seconds())
    except Exception:
        return None


def _baseline_to_crawler_cooldown(avg_latency, baseline_response, baseline_completed_at=None, now=None):
    response = baseline_response or {}
    headers = response.get("headers") or {}
    retry_after = _parse_retry_after_seconds(
        _header_value(headers, "Retry-After"),
        reference_time=baseline_completed_at or now
    )

    try:
        status_code = int(response.get("status_code") or 0)
    except Exception:
        status_code = 0

    cooldown = 0.0
    reason = None

    if status_code == 429:
        cooldown = retry_after if retry_after is not None else RATE_LIMITED_BASELINE_CRAWLER_COOLDOWN_SECONDS
        reason = "retry_after" if retry_after is not None else "baseline_429"
    elif retry_after is not None:
        cooldown = retry_after
        reason = "retry_after"
    elif avg_latency is not None and avg_latency < 1.0:
        cooldown = FAST_BASELINE_CRAWLER_COOLDOWN_SECONDS
        reason = "fast_baseline"

    if cooldown <= 0:
        return 0.0, None

    if now is None:
        now = time.time()
    if baseline_completed_at is not None:
        cooldown = max(0.0, cooldown - max(0.0, now - baseline_completed_at))

    return cooldown, reason


def _share_baseline_pacing_state(baseline_engine, request_engine):
    try:
        request_engine.rate_limiter.last_request_time = baseline_engine.rate_limiter.last_request_time
    except Exception:
        pass


def _to_int(value):
    try:
        return int(value)
    except Exception:
        return None


def _auth_length_delta(evidence):
    return _to_float(
        evidence.get("length_delta")
        or evidence.get("length_difference")
        or evidence.get("len_diff")
        or evidence.get("length_diff")
        or 0,
        default=0.0
    )


def _auth_preflight_blocks_client_reportable(evidence):
    if not isinstance(evidence, dict):
        return False

    auth_quality = str(evidence.get("auth_quality") or "").strip().lower()
    if auth_quality and auth_quality in {"none", "weak", "partial"}:
        return True

    if "auth_preflight_passed" in evidence and not _truthy_auth_flag(evidence.get("auth_preflight_passed")):
        return True

    return False


def _normalize_auth_context_label(value):
    return str(value or "").strip().upper()


def _truthy_auth_flag(value):
    if isinstance(value, bool):
        return value

    return str(value or "").strip().lower() in {"1", "true", "yes", "y"}


def _auth_context_summary_fields(sanity):
    sanity = dict(sanity or {})
    user_a_label = (
        _normalize_auth_context_label(
            sanity.get("user_a_classification") or sanity.get("user_a_status")
        )
        or "WEAK_AUTH_CONTEXT"
    )
    user_b_label = (
        _normalize_auth_context_label(
            sanity.get("user_b_classification") or sanity.get("user_b_status")
        )
        or "WEAK_AUTH_CONTEXT"
    )
    users_distinct = _truthy_auth_flag(
        sanity.get("users_distinct_from_each_other")
        if sanity.get("users_distinct_from_each_other") is not None
        else sanity.get("user_a_vs_user_b_distinct")
    )
    supported = (
        user_a_label == VALID_AUTH_CONTEXT_LABEL
        and user_b_label == VALID_AUTH_CONTEXT_LABEL
        and users_distinct
    )

    return {
        "auth_context_validation": (
            "multi_context_auth_observed"
            if supported
            else "insufficient_or_weak_auth_context"
        ),
        "user_a_context_validation": user_a_label,
        "user_b_context_validation": user_b_label,
        "user_a_vs_user_b_distinct": users_distinct,
    }


def _auth_context_support_decision(evidence):
    evidence = evidence if isinstance(evidence, dict) else {}
    auth_context_validation = str(
        evidence.get("auth_context_validation") or ""
    ).strip().lower()

    if auth_context_validation in WEAK_AUTH_CONTEXT_VALIDATIONS:
        return False, "weak_or_insufficient_auth_context"

    has_final_context_health = any(
        key in evidence
        for key in (
            "user_a_context_validation",
            "user_b_context_validation",
            "user_a_vs_user_b_distinct",
        )
    )
    if has_final_context_health:
        user_a_label = _normalize_auth_context_label(
            evidence.get("user_a_context_validation")
        )
        user_b_label = _normalize_auth_context_label(
            evidence.get("user_b_context_validation")
        )

        if user_a_label in WEAK_AUTH_CONTEXT_LABELS or user_b_label in WEAK_AUTH_CONTEXT_LABELS:
            return False, "weak_or_insufficient_auth_context"

        if (
            user_a_label != VALID_AUTH_CONTEXT_LABEL
            or user_b_label != VALID_AUTH_CONTEXT_LABEL
        ):
            return False, "missing_auth_context_validation"

        if not _truthy_auth_flag(evidence.get("user_a_vs_user_b_distinct")):
            return False, "non_distinct_auth_contexts"

        return True, "strong_auth_context"

    if auth_context_validation == "multi_context_auth_observed":
        return True, "legacy_multi_context_auth_observed"

    return False, "missing_auth_context_validation"


def _auth_validation_decision(finding):
    vuln_type = str(
        _read_finding_field(finding, "vuln_type")
        or _read_finding_field(finding, "type")
        or ""
    ).lower()

    if vuln_type not in AUTH_VALIDATION_FINDING_TYPES:
        return True, "not_applicable", "non_auth_finding"

    evidence = _finding_evidence_dict(finding)
    noise_marker = str(
        evidence.get("noise_reason")
        or evidence.get("suppression_reason")
        or evidence.get("difference_type")
        or evidence.get("validation_failure")
        or ""
    ).strip().lower()

    if noise_marker in AUTH_NOISE_MARKERS:
        return False, "suppressed_noise", noise_marker

    gated = apply_auth_diff_false_positive_gate(finding)
    if gated.get("downgraded"):
        return False, "needs_manual_review", "status_delta_without_ownership_proof"

    if _auth_preflight_blocks_client_reportable(evidence):
        return False, "needs_manual_review", AUTH_PREFLIGHT_NOT_STRONG

    status_user_a = _to_int(
        evidence.get("status_user_a")
        or evidence.get("user_a_status")
    )
    status_user_b = _to_int(
        evidence.get("status_user_b")
        or evidence.get("user_b_status")
    )
    similarity_raw = evidence.get("similarity")
    similarity = None if similarity_raw is None else _to_float(similarity_raw, default=1.0)
    length_delta = _auth_length_delta(evidence)
    auth_context_supported, auth_context_reason = _auth_context_support_decision(evidence)

    if not auth_context_supported:
        return False, "suppressed_noise", auth_context_reason

    statuses_present = status_user_a is not None and status_user_b is not None
    statuses_differ = statuses_present and status_user_a != status_user_b
    both_success = statuses_present and 200 <= status_user_a < 300 and 200 <= status_user_b < 300
    one_success = statuses_present and (
        (200 <= status_user_a < 300) != (200 <= status_user_b < 300)
    )
    material_body_delta = (
        length_delta >= 1000
        and similarity is not None
        and similarity <= 0.95
    )

    if vuln_type == "confirmed_bola_candidate":
        if both_success and material_body_delta:
            return True, "validated", "confirmed_bola_material_cross_context_delta"
        return False, "suppressed_noise", "insufficient_confirmed_bola_evidence"

    if both_success and material_body_delta:
        return True, "validated", "cross_user_protected_content_delta"

    if one_success and (material_body_delta or length_delta >= 500):
        return True, "validated", "cross_context_authorization_boundary_difference"

    if statuses_differ and material_body_delta:
        return True, "validated", "material_status_and_body_difference"

    if similarity is not None and similarity >= 0.98 and length_delta < 1000:
        return False, "suppressed_noise", "cosmetic_or_near_identical_response"

    return False, "suppressed_noise", "insufficient_cross_context_evidence"


def _annotate_auth_validation(finding, status, reason):
    evidence = _finding_evidence_dict(finding)
    if not isinstance(finding, dict) and not evidence:
        return

    evidence = dict(evidence or {})
    evidence["validation_status"] = status
    evidence["validation_reason"] = reason
    if status == "validated":
        evidence["reportability"] = "client_reportable"
    elif status == "needs_manual_review":
        evidence["reportability"] = "internal_review"
    else:
        evidence["reportability"] = "suppressed"
    _write_finding_field(finding, "evidence", evidence)


def _xss_validation_decision(finding):
    vuln_type = str(
        _read_finding_field(finding, "vuln_type")
        or _read_finding_field(finding, "type")
        or ""
    ).lower()

    if vuln_type not in REFLECTED_XSS_FINDING_TYPES:
        return True, "not_applicable", "non_xss_finding"

    evidence = _finding_evidence_dict(finding)
    validation_status = str(
        _read_finding_field(finding, "validation_status")
        or evidence.get("validation_status")
        or ""
    ).strip().lower()
    validation_reason = str(
        _read_finding_field(finding, "validation_reason")
        or evidence.get("validation_reason")
        or ""
    ).strip().lower()
    reportability = str(
        _read_finding_field(finding, "reportability")
        or evidence.get("reportability")
        or ""
    ).strip().lower()
    context = str(evidence.get("context") or evidence.get("xss_context") or "").strip().lower()
    payload = _read_finding_field(finding, "payload") or evidence.get("payload")
    payload_reflected = _truthy_auth_flag(
        evidence.get("payload_reflected")
        or evidence.get("reflection_confirmed")
    )

    if (
        validation_status == "validated"
        and reportability == "client_reportable"
        and validation_reason.startswith("reflected_payload_executable_context")
        and context in {"html", "attribute", "script"}
        and payload
        and payload_reflected
    ):
        return True, "validated", validation_reason

    return False, "suppressed_noise", "missing_reflected_xss_validation_evidence"


def _annotate_xss_validation(finding, status, reason):
    evidence = dict(_finding_evidence_dict(finding) or {})
    evidence["validation_status"] = status
    evidence["validation_reason"] = reason
    evidence["reportability"] = (
        "client_reportable" if status == "validated" else "suppressed"
    )
    _write_finding_field(finding, "evidence", evidence)


def _filter_reportable_findings(findings):
    reportable = []
    suppressed = 0

    for finding in list(findings or []):
        keep, status, reason = _auth_validation_decision(finding)

        if status != "not_applicable":
            _annotate_auth_validation(finding, status, reason)
        else:
            keep, status, reason = _xss_validation_decision(finding)
            if status != "not_applicable":
                _annotate_xss_validation(finding, status, reason)

        if keep:
            reportable.append(finding)
        else:
            suppressed += 1

    return reportable, suppressed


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
        if vuln_type not in ("auth_diff", "broken_access_control"):
            continue

        url = str(read_field("url") or read_field("affected_url") or "")
        if not url:
            continue

        evidence = read_field("evidence") or {}
        if not isinstance(evidence, dict):
            evidence = {}

        gated = apply_auth_diff_false_positive_gate(finding)
        if gated.get("downgraded"):
            continue

        keep, validation_status, validation_reason = _auth_validation_decision(finding)
        if (
            not keep
            or validation_status != "validated"
            or validation_reason != "cross_user_protected_content_delta"
        ):
            continue

        status = evidence.get("status", 200)
        status_user_a = _to_int(
            evidence.get("status_user_a")
            or evidence.get("user_a_status")
        )
        status_user_b = _to_int(
            evidence.get("status_user_b")
            or evidence.get("user_b_status")
        )
        similarity = _to_float(evidence.get("similarity"), default=1.0)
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

        if status_user_a is None or status_user_b is None:
            continue
        if not (200 <= status_user_a < 300 and 200 <= status_user_b < 300):
            continue
        if similarity > 0.95:
            continue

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
        extra_headers=None,
        scan_context_label=None,
        auth_context_profiles=None,
        controlled_execution=False,
        bounty_mode=False,
        bounty_context=None,
        custom_url_limit=False,
        effective_mode=None,
        request_rate_limit=None
    ):
        self.target = target
        self.profile = profile
        self.controlled_execution = bool(controlled_execution)
        self.bounty_mode = bool(bounty_mode)
        self.bounty_context = dict(bounty_context or {})
        selected_mode = str(mode or "quick").lower()
        self.custom_url_limit = (
            (bool(custom_url_limit) or selected_mode == "custom")
            and not self.controlled_execution
            and not self.bounty_mode
        )
        self.mode = "quick" if self.controlled_execution else selected_mode
        fallback_effective_mode = "balanced" if self.mode == "custom" else self.mode
        self.effective_mode = (
            "quick"
            if self.controlled_execution
            else str(effective_mode or fallback_effective_mode).lower()
        )
        self.no_crawl = True if self.controlled_execution else no_crawl
        self.feature_groups = set(feature_groups) if feature_groups else None
        self.aggressive_ssrf = aggressive_ssrf
        self.extra_headers = dict(extra_headers or {})
        try:
            self.request_rate_limit = float(request_rate_limit) if request_rate_limit else None
        except Exception:
            self.request_rate_limit = None
        if self.controlled_execution:
            self.max_urls_override = 1
        else:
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
        self.auth_preflight_result = evaluate_auth_preflight(
            auth_context_profiles=self.auth_context_profiles,
            available_contexts=[]
        )
        self.auth_diff_compared_endpoints = 0
        self._auth_diff_session = None

        self._lock = threading.Lock()
        self._thread = None

        self._adaptive_passive_timeout = 30
        self._adaptive_active_timeout = 180
        self._adaptive_enrichment_timeout = 30
        self._scan_time_budget_seconds = None
        self._scan_budget_reached = False

        # Scan timer
        self._scan_start = None

    def _apply_auth_context(self, request_engine):
        if request_engine is None:
            return

        try:
            if self.extra_headers:
                request_engine.update_headers(dict(self.extra_headers))
        except Exception:
            pass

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
            if self.extra_headers:
                engine.update_headers(dict(self.extra_headers))
        except Exception:
            pass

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
        auth_context_fields = _auth_context_summary_fields(
            analysis.get("auth_context_sanity")
        )
        self.auth_preflight_result = evaluate_auth_preflight(
            auth_context_profiles=self.auth_context_profiles,
            auth_context_sanity=analysis.get("auth_context_sanity"),
            available_contexts=self.auth_diff_contexts
        )
        auth_preflight_evidence = auth_preflight_fields(self.auth_preflight_result)
        log_info(f"[AUTH_PREFLIGHT] Quality: {self.auth_preflight_result.get('auth_quality')}")
        log_info(f"[AUTH_PREFLIGHT] Passed: {self.auth_preflight_result.get('auth_preflight_passed')}")
        log_info(
            "[AUTH_PREFLIGHT] Reasons: "
            f"{','.join(self.auth_preflight_result.get('reasons') or []) or '-'}"
        )
        log_info(f"[AUTH_PREFLIGHT] Recommendation: {self.auth_preflight_result.get('recommendation')}")

        events = list(analysis.get("events", []) or [])
        for event in events:
            log_info(event)

        findings = list(analysis.get("findings", []) or [])

        # NEW: enrich analyzer findings before returning
        def _snapshot_for_context(context_label, url):
            context_data = dict(current_contexts.get(context_label) or {})
            snapshots = dict(context_data.get("snapshots") or {})
            return dict(snapshots.get(url) or {})

        for finding in findings:
            try:
                url = finding.get("url") or finding.get("affected_url")
                if not url:
                    continue

                snap_a = _snapshot_for_context("Authenticated (User A)", url)
                snap_b = _snapshot_for_context("Authenticated (User B)", url)

                body_a = str(snap_a.get("body") or "")
                body_b = str(snap_b.get("body") or "")

                len_a = len(body_a)
                len_b = len(body_b)

                delta = abs(len_a - len_b)

                if len_a > 0 and len_b > 0:
                    similarity = round(min(len_a, len_b) / max(len_a, len_b), 4)
                else:
                    similarity = None

                evidence = dict(finding.get("evidence") or {})

                evidence.update({
                    "status_user_a": snap_a.get("status_code"),
                    "status_user_b": snap_b.get("status_code"),
                    "user_a_length": len_a,
                    "user_b_length": len_b,
                    "length_delta": delta,
                    "similarity": similarity,
                })
                evidence.update(auth_context_fields)
                evidence.update(auth_preflight_evidence)

                finding["evidence"] = evidence

            except Exception:
                continue

        findings, suppressed_auth_findings = _filter_reportable_findings(findings)
        if suppressed_auth_findings:
            log_info(
                f"[AUTH_DIFF] Suppressed noisy auth findings: {suppressed_auth_findings}"
            )

        if findings and len(findings) >= 3:
            return findings

        fallback_findings = []
        candidate_urls = list(target_urls or [])
        prioritized_urls = [
            url for url in candidate_urls
            if any(token in str(url).lower() for token in (
                "/api/", "/user", "/users", "/account", "/profile",
                "/address", "/card", "/basket", "/order",
                "/complaint", "/feedback", "/security",
                "/quantity", "/challenge", "/hint"
            ))
        ] or candidate_urls

        used_urls = set()

        def _snapshot_for_context(context_label, url):
            context_data = dict(current_contexts.get(context_label) or {})
            snapshots = dict(context_data.get("snapshots") or {})
            if not snapshots:
                return {}

            candidate_url = str(url or "")
            candidate_urls_for_lookup = [candidate_url]

            try:
                defragged_url, _ = urldefrag(candidate_url)
                if defragged_url and defragged_url not in candidate_urls_for_lookup:
                    candidate_urls_for_lookup.append(defragged_url)
            except Exception:
                pass

            for lookup_url in candidate_urls_for_lookup:
                if lookup_url in snapshots:
                    return dict(snapshots.get(lookup_url) or {})

            lowered_candidates = {str(lookup_url or "").lower() for lookup_url in candidate_urls_for_lookup}
            for snapshot_url, snapshot_data in snapshots.items():
                snapshot_url_text = str(snapshot_url or "")
                if snapshot_url_text.lower() in lowered_candidates:
                    return dict(snapshot_data or {})

                try:
                    snapshot_defragged_url, _ = urldefrag(snapshot_url_text)
                    if str(snapshot_defragged_url or "").lower() in lowered_candidates:
                        return dict(snapshot_data or {})
                except Exception:
                    continue

            return {}

        def _snapshot_status(snapshot):
            if not snapshot:
                return None

            status_raw = snapshot.get("status_code")
            if status_raw is None:
                status_raw = snapshot.get("status")

            if status_raw is None:
                return None

            try:
                return int(status_raw)
            except Exception:
                return status_raw

        def _snapshot_body(snapshot):
            if not snapshot or "body" not in snapshot:
                return None

            body = snapshot.get("body")
            if body is None:
                return None

            return str(body)

        def _snapshot_length(snapshot):
            body = _snapshot_body(snapshot)
            if body is not None:
                return len(body)

            length_raw = snapshot.get("response_length") if snapshot else None
            if length_raw is None and snapshot:
                length_raw = snapshot.get("length")

            if length_raw is None:
                return None

            try:
                return int(length_raw)
            except Exception:
                return None

        for event in events:
            event_text = str(event or "").strip()
            if not event_text.startswith("[DIFF] "):
                continue

            try:
                parts = {}
                for token in event_text.replace("[DIFF]", "", 1).strip().split():
                    if "=" not in token:
                        continue
                    key, value = token.split("=", 1)
                    parts[key.strip()] = value.strip()

                len_diff_raw = parts.get("len_diff", "0")
                try:
                    len_diff = float(len_diff_raw)
                except Exception:
                    len_diff = 0.0

                if len_diff < 150:
                    continue

                param = parts.get("param")
                value = parts.get("value")
                status_raw = parts.get("status", "0")

                try:
                    status = int(status_raw)
                except Exception:
                    status = 0

                matched_url = None
                for candidate_url in prioritized_urls:
                    lowered = str(candidate_url).lower()
                    if candidate_url in used_urls:
                        continue
                    if any(token in lowered for token in (
                        "/users", "/cards", "/address", "/basket",
                        "/complaints", "/feedback", "/security",
                        "/quantity", "/challenges", "/hints"
                    )):
                        matched_url = candidate_url
                        break

                if matched_url is None:
                    for candidate_url in prioritized_urls:
                        if candidate_url not in used_urls:
                            matched_url = candidate_url
                            break

                if matched_url is None:
                    matched_url = self.target

                used_urls.add(matched_url)

                user_a_snapshot = _snapshot_for_context("Authenticated (User A)", matched_url)
                user_b_snapshot = _snapshot_for_context("Authenticated (User B)", matched_url)
                status_user_a = _snapshot_status(user_a_snapshot)
                status_user_b = _snapshot_status(user_b_snapshot)
                user_a_body = _snapshot_body(user_a_snapshot)
                user_b_body = _snapshot_body(user_b_snapshot)
                user_a_length = _snapshot_length(user_a_snapshot)
                user_b_length = _snapshot_length(user_b_snapshot)
                if user_a_length is not None and user_b_length is not None:
                    length_delta = abs(user_a_length - user_b_length)
                else:
                    length_delta = None

                if user_a_body is not None and user_b_body is not None and user_a_body == user_b_body:
                    similarity = 1.0
                elif (
                    user_a_body is not None
                    and user_b_body is not None
                    and user_a_length
                    and user_b_length
                    and user_a_length > 0
                    and user_b_length > 0
                ):
                    similarity = round(
                        min(user_a_length, user_b_length) / max(user_a_length, user_b_length),
                        4
                    )
                else:
                    similarity = None

                fallback_findings.append({
                    "vuln_type": "broken_access_control",
                    "type": "broken_access_control",
                    "title": "Potential Broken Access Control",
                    "summary": "A strong authentication differential was detected for this endpoint.",
                    "description": "A strong authentication differential was detected for this endpoint.",
                    "severity": "High",
                    "parameter": param,
                    "url": matched_url,
                    "affected_url": matched_url,
                    "confidence": 0.8,
                    "evidence": {
                        "param": param,
                        "value": value,
                        "status": status,
                        "len_diff": len_diff,
                        "status_user_a": status_user_a,
                        "status_user_b": status_user_b,
                        "user_a_length": user_a_length,
                        "user_b_length": user_b_length,
                        "length_delta": length_delta,
                        "similarity": similarity,
                    }
                })
                fallback_findings[-1]["evidence"].update(auth_context_fields)
                fallback_findings[-1]["evidence"].update(auth_preflight_evidence)
            except Exception:
                continue

        if fallback_findings:
            log_info(f"[DEBUG] Fallback auth findings generated: {len(fallback_findings)}")

        fallback_findings, suppressed_fallback_findings = _filter_reportable_findings(fallback_findings)
        if suppressed_fallback_findings:
            log_info(
                f"[AUTH_DIFF] Suppressed noisy fallback auth findings: {suppressed_fallback_findings}"
            )

        return fallback_findings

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

    def _resolve_scan_time_budget_seconds(self):
        if self.controlled_execution or self.bounty_mode:
            return None

        if self.effective_mode != "deep":
            return None

        try:
            url_cap = int(self.max_urls_override or 0)
        except Exception:
            url_cap = 0

        if 0 < url_cap <= DEEP_CUSTOM_SMALL_URL_LIMIT:
            return DEEP_CUSTOM_SCAN_TIME_BUDGET_SECONDS

        return None

    def _scan_elapsed_seconds(self):
        if self._scan_start is None:
            return 0.0

        return max(0.0, time.time() - self._scan_start)

    def _scan_time_budget_reached(self):
        if not self._scan_time_budget_seconds:
            return False

        return self._scan_elapsed_seconds() >= self._scan_time_budget_seconds

    def _log_scan_time_budget_reached(self):
        if self._scan_budget_reached:
            return

        self._scan_budget_reached = True
        log_info("[ScanController] Scan time budget reached")
        log_info("[ScanController] Scan budget reached; report contains completed results")

    # ---------------------------------------------------------
     

    def run(self):

        require_license_gate_verified()

        self._scan_start = time.time()
        self._scan_time_budget_seconds = self._resolve_scan_time_budget_seconds()

        with self._lock:
            self.status = "running"

        log_info("[ScanController] === Scan setup ===")
        log_info(f"[ScanController] Starting scan {self.scan_id}")
        log_info(f"[ScanController] Target: {self.target}")
        log_info(f"[ScanController] Mode: {self.mode}")
        if self.mode != self.effective_mode:
            log_info(f"[ScanController] Behavior: {self.effective_mode}")
        if self._scan_time_budget_seconds:
            log_info(
                "[ScanController] Scan runtime budget: "
                f"{self._scan_time_budget_seconds}s"
            )
        log_info(f"[ScanController] Scan context: {self.scan_context_label}")
        if self.controlled_execution:
            log_info(
                "[SAFE_MODE] Controlled real-target execution active | "
                "mode=quick | crawl=disabled | url_limit=1 | "
                "pacing=conservative | validation_filtering=active"
            )
        if self.bounty_mode:
            log_info(
                "[BOUNTY] Program-aware safeguards active | "
                "exact_endpoint_only | low_noise | auth_diff_priority | sanitized_poc_output"
            )
        log_info(
            f"[AUTH_DIFF] Replay limit for mode '{self.mode}': "
            f"{AUTH_DIFF_REPLAY_LIMITS.get(self.effective_mode, AUTH_DIFF_REPLAY_LIMITS['balanced'])}"
        )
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
            requests_per_second=min(
                1 if self.controlled_execution else 2,
                self.request_rate_limit or (1 if self.controlled_execution else 2)
            ),
            proxies=None,
            verify_ssl=False
        )
        self._apply_auth_context(temp_engine)
        self._bind_auth_diff_observer(temp_engine)

        baseline_response = None
        baseline_completed_at = None

        try:
            samples = []
            log_info("[ScanController] Measuring baseline latency")

            for _ in range(1):
                start = time.time()
                baseline_response = temp_engine.get(self.target)
                baseline_completed_at = time.time()
                samples.append(baseline_completed_at - start)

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

        if self.controlled_execution:
            rps = 1
            retries = 0
        if self.request_rate_limit:
            rps = min(rps, self.request_rate_limit)
        if self.controlled_execution:
            log_info(f"[SAFE_MODE] Conservative request pacing enforced: {rps:g} rps | retries=0")
        if self.bounty_mode:
            log_info(f"[BOUNTY] Effective request pacing ceiling: {rps:g} rps")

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
        _share_baseline_pacing_state(temp_engine, request_engine)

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

        if self._scan_time_budget_seconds:
            self._adaptive_passive_timeout = min(
                self._adaptive_passive_timeout,
                DEEP_CUSTOM_PASSIVE_TIMEOUT_SECONDS
            )
            self._adaptive_active_timeout = min(
                self._adaptive_active_timeout,
                DEEP_CUSTOM_ACTIVE_TIMEOUT_SECONDS
            )
            self._adaptive_enrichment_timeout = min(
                self._adaptive_enrichment_timeout,
                DEEP_CUSTOM_ENRICHMENT_TIMEOUT_SECONDS
            )
            log_info(
                "[ScanController] Bounded deep stage budgets -> "
                f"passive:{self._adaptive_passive_timeout}s "
                f"active:{self._adaptive_active_timeout}s "
                f"enrichment:{self._adaptive_enrichment_timeout}s"
            )

        log_info(
            f"[ScanController] Stage timeouts -> passive:{self._adaptive_passive_timeout}s "
            f"active:{self._adaptive_active_timeout}s "
            f"enrichment:{self._adaptive_enrichment_timeout}s"
        )

        # -----------------------------------------------------

        crawl_depth = self._resolve_depth()

        scope_controller = ScopeController(
            base_target=self.target,
            allow_subdomains=True
        )

        log_info("[ScanController] === Crawl discovery ===")

        if self.no_crawl:
            log_info("[Crawler] Disabled by user")
            discovered_urls = [self.target]
            no_crawl_url_cap = self.max_urls_override or MODE_URL_LIMITS.get(
                self.effective_mode,
                MODE_URL_LIMITS["balanced"]
            )
            self.crawl_stats = {
                "discovery_quality": "seed_only",
                "discovery_degraded": True,
                "discovery_degraded_reasons": ["crawl_disabled"],
                "degraded_reasons": ["crawl_disabled"],
                "discovered_url_count": 1,
                "selected_url_count": 1,
                "requested_url_cap": no_crawl_url_cap,
                "seed_only": True,
                "recovery_sources_attempted": [],
                "recovery_urls_added": 0,
                "coverage_warning": "crawl disabled; coverage is limited to the target URL",
            }
            log_info("[Crawler] URLs discovered by crawler: 0")
            log_info("[Crawler] Effective URL list size: 1")

        else:
            crawler_start_cooldown, crawler_start_cooldown_reason = _baseline_to_crawler_cooldown(
                avg_latency,
                baseline_response,
                baseline_completed_at
            )
            if crawler_start_cooldown > 0:
                log_info(
                    "[Crawler] Startup cooldown after baseline "
                    f"({crawler_start_cooldown_reason}): {round(crawler_start_cooldown, 3)}s"
                )
                time.sleep(crawler_start_cooldown)

            log_info(f"[Crawler] Starting crawl (depth={crawl_depth})")

            mode_url_limit = self.max_urls_override or MODE_URL_LIMITS.get(
                self.effective_mode,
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

            degraded_reasons = list((crawl_stats or {}).get("degraded_reasons") or [])
            if (crawl_stats or {}).get("discovery_degraded"):
                log_info(
                    "[ScanController] Discovery degraded: "
                    f"{','.join(degraded_reasons) if degraded_reasons else 'unknown'}"
                )
            if (crawl_stats or {}).get("seed_rate_limited") and mode_url_limit > 1:
                log_info(
                    "[ScanController] Deep/broad scan degraded by seed rate limiting; "
                    "discovery is incomplete and results may be seed-only/root-only."
                )

            if len(discovered_urls) <= 1 and fetch_failures > 0:
                log_info("[Crawler] Fallback to seed URL only (degraded discovery)")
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
            self.effective_mode,
            MODE_URL_LIMITS["balanced"]
        )

        discovered_urls = discovered_urls[:url_limit]
        self.selected_urls = list(discovered_urls)

        try:
            self.profile.scan_url_batch_size = len(discovered_urls)
        except Exception:
            pass

        log_info(f"[ScanController] URLs discovered total: {total_discovered_before_trim}")
        if self.custom_url_limit:
            log_info(
                "[ScanController] Custom URL cap: "
                f"{url_limit} (maximum; {self.effective_mode} crawl/scanner behavior)"
            )
        else:
            log_info(f"[ScanController] URL limit for mode '{self.mode}': {url_limit}")
        log_info(f"[ScanController] URLs selected for scan: {len(discovered_urls)}")

        self.crawl_stats = dict(self.crawl_stats or {})
        degraded_reasons = list(
            self.crawl_stats.get("discovery_degraded_reasons")
            or self.crawl_stats.get("degraded_reasons")
            or []
        )
        seed_only = len(discovered_urls) <= 1
        if seed_only and "seed_only" not in degraded_reasons:
            degraded_reasons.append("seed_only")
        if len(discovered_urls) < url_limit and degraded_reasons and "limited_url_discovery" not in degraded_reasons:
            degraded_reasons.append("limited_url_discovery")

        discovery_quality = str(self.crawl_stats.get("discovery_quality") or "").strip()
        if seed_only:
            discovery_quality = "seed_only"
        elif degraded_reasons or self.crawl_stats.get("discovery_degraded"):
            discovery_quality = "degraded"
        elif not discovery_quality:
            discovery_quality = "normal"

        coverage_warning = str(self.crawl_stats.get("coverage_warning") or "").strip()
        if not coverage_warning:
            if discovery_quality == "seed_only":
                coverage_warning = "only 1 URL discovered; coverage is seed-only"
            elif discovery_quality == "degraded":
                coverage_warning = "discovery degraded; URL coverage is incomplete"

        self.crawl_stats.update({
            "discovery_quality": discovery_quality,
            "discovery_degraded": bool(degraded_reasons) or discovery_quality in ("seed_only", "degraded"),
            "discovery_degraded_reasons": list(dict.fromkeys(degraded_reasons)),
            "degraded_reasons": list(dict.fromkeys(degraded_reasons)),
            "discovered_url_count": total_discovered_before_trim,
            "selected_url_count": len(discovered_urls),
            "requested_url_cap": url_limit,
            "recovery_urls_added": int(self.crawl_stats.get("recovery_urls_added", 0) or 0),
            "seed_only": bool(seed_only),
            "coverage_warning": coverage_warning,
        })
        log_info(f"[ScanController] Discovery quality: {discovery_quality}")
        if coverage_warning:
            log_info(f"[ScanController] Coverage warning: {coverage_warning}")

        # -----------------------------------------------------

        log_info("[ScanController] === Stage execution ===")
        stages = self._build_stages()
        log_info(f"[ScanController] Final URL batch size: {len(discovered_urls)}")
        engine = StageEngine(stages)

        all_findings = []

        try:
            total_urls = len(discovered_urls)

            for index, url in enumerate(discovered_urls, start=1):
                if self._scan_time_budget_reached():
                    self._log_scan_time_budget_reached()
                    log_info(
                        "[ScanController] Stopping remaining URLs after "
                        f"{index - 1}/{total_urls} due to scan budget"
                    )
                    break

                log_info(f"[ScanController] Scanning URL {index}/{total_urls}: {url}")

                findings = engine.run(
                    url,
                    self.profile,
                    request_engine,
                    progress_callback=self._progress_callback,
                    cancel_token=self.cancel_token
                )

                all_findings.extend(findings)

                if self._scan_time_budget_reached() and index < total_urls:
                    self._log_scan_time_budget_reached()
                    log_info("[ScanController] Stage budget reached")
                    log_info(
                        "[ScanController] Stopping remaining URLs after "
                        f"{index}/{total_urls} due to scan budget"
                    )
                    break
            log_info("[AUTH_DIFF_TIMING] Main scan loop finished")

        except Exception as e:
            log_info(f"[ScanController] Scan error: {e}")

        try:
            if self._scan_time_budget_reached():
                self._log_scan_time_budget_reached()
                log_info("[AUTH_DIFF] Final replay skipped: scan time budget reached")
            else:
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

                prioritized_urls = sorted(prioritized_urls, key=lambda value: str(value).lower())
                remaining_urls = sorted(remaining_urls, key=lambda value: str(value).lower())
                auth_diff_replay_limit = AUTH_DIFF_REPLAY_LIMITS.get(
                    self.effective_mode,
                    AUTH_DIFF_REPLAY_LIMITS["balanced"]
                )
                auth_diff_target_urls = (prioritized_urls + remaining_urls)[:auth_diff_replay_limit]
                log_info(
                    f"[AUTH_DIFF] Replay target selection: mode={self.mode} "
                    f"behavior={self.effective_mode} "
                    f"limit={auth_diff_replay_limit} prioritized={len(prioritized_urls)} "
                    f"remaining={len(remaining_urls)} selected={len(auth_diff_target_urls)}"
                )
                log_info("[AUTH_DIFF_TIMING] Starting final auth diff replay")
                auth_diff_replay_started = time.time()
                auth_diff_findings = self._run_auth_differential_analysis(
                    auth_diff_target_urls,
                    request_engine=request_engine
                )
                auth_diff_findings, promoted_auth_count = _promote_strong_auth_findings(auth_diff_findings)
                auth_diff_findings, suppressed_auth_count = _filter_reportable_findings(auth_diff_findings)
                all_findings.extend(auth_diff_findings)
                auth_diff_replay_duration = round(time.time() - auth_diff_replay_started, 2)
                log_info(
                    f"[AUTH_DIFF] Final replay completed in {auth_diff_replay_duration}s | "
                    f"findings={len(auth_diff_findings)} | promotions={promoted_auth_count} | "
                    f"suppressed={suppressed_auth_count} | compared_endpoints={self.auth_diff_compared_endpoints}"
                )
        except Exception as e:
            log_info(f"[Auth Diff] Analysis skipped: {e}")

        log_info("[AUTH_DIFF_TIMING] Final result assembly")
        all_findings, suppressed_final_count = _filter_reportable_findings(all_findings)
        if suppressed_final_count:
            log_info(
                f"[VALIDATION] Suppressed non-reportable auth/noise findings: {suppressed_final_count}"
            )
        self.results = self._finalize(all_findings)

        try:
            auth_usage_summary = request_engine.auth_context_usage_summary()
            if auth_usage_summary and auth_usage_summary != "none":
                log_info(f"[AUTH CTX] Request context usage summary: {auth_usage_summary}")
        except Exception:
            pass

        with self._lock:
            if self.status != "cancelled":
                self.status = "completed"

        duration = round(time.time() - self._scan_start, 2)

        log_info(f"Scan completed: {self.scan_id}")
        log_info(f"[ScanController] Duration: {duration}s")
        log_info(f"[ScanController] Findings: {len(self.results)}")

        try:
            severity_counts = {}
            type_counts = {}

            for finding in list(self.results or []):
                severity_key = str(finding.get("severity") or "unknown").lower()
                type_key = str(
                    finding.get("vuln_type") or finding.get("type") or "unknown"
                ).lower()
                severity_counts[severity_key] = severity_counts.get(severity_key, 0) + 1
                type_counts[type_key] = type_counts.get(type_key, 0) + 1

            severity_summary = ", ".join(
                f"{key}={severity_counts[key]}"
                for key in sorted(severity_counts)
            ) or "none"
            type_summary = ", ".join(
                f"{key}={type_counts[key]}"
                for key in sorted(type_counts)
            ) or "none"

            log_info(f"[Results] Findings by severity: {severity_summary}")
            log_info(f"[Results] Findings by type: {type_summary}")
        except Exception:
            pass

        return self.scan_id, self.results

    # ---------------------------------------------------------

    def _resolve_depth(self):

        if self.effective_mode == "deep":
            return 4
        elif self.effective_mode == "balanced":
            return 2

        return 1

    # ---------------------------------------------------------

    def _build_stages(self):

        log_info("[ScanController] Initializing scan stages")

        passive = PassiveStage(mode=self.effective_mode)

        active = ActiveStage(
            attacker_host="test.loopteck.com",
            mode=self.effective_mode,
            aggressive_ssrf=self.aggressive_ssrf
        )

        enrichment = EnrichmentStage(mode=self.effective_mode)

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
                enrichment.execute,
                timeout=self._adaptive_enrichment_timeout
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

            vuln_type = str(
                getattr(f, "vuln_type", None)
                or getattr(f, "type", None)
                or ""
            ).lower()
            if vuln_type in AUTH_VALIDATION_FINDING_TYPES:
                keep, _, _ = _auth_validation_decision(f)
                if not keep:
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
        auth_related_types = {
            "confirmed_bola_candidate",
            "broken_access_control",
            "auth_diff",
            "idor"
        }
        auth_title = "Broken Object Level Authorization (BOLA / IDOR)"
        auth_summary = (
            "The application exposes user-specific resources through direct object references "
            "without enforcing proper server-side authorization checks."
        )
        auth_description = (
            "SentinelHunter detected significant response differences between distinct "
            "authenticated users when accessing the same endpoint with manipulated object "
            "identifiers. This behavior indicates a broken object-level authorization "
            "vulnerability, where one user may be able to access data associated with "
            "another user."
        )
        auth_impact = (
            "An attacker may access, enumerate, or extract other users' data, leading to "
            "sensitive information disclosure, privacy violations, and potential "
            "account-impacting abuse."
        )
        auth_remediation = (
            "Validate resource ownership on the server side for every request, ensure "
            "requested objects belong to the authenticated user, and return HTTP 403 for "
            "unauthorized access attempts."
        )
        auth_recommendation = (
            "Enforce strict object-level authorization checks, avoid exposing predictable "
            "direct object references where possible, and verify ownership before returning "
            "user-associated data."
        )

        for f in deduplicated:
            if isinstance(f, dict):
                vuln_type = f.get("vuln_type") or f.get("type")
                title = f.get("title")
                raw_summary = f.get("summary")
                raw_description = f.get("description")
                summary = raw_summary or raw_description
                description = raw_description or raw_summary
                url = f.get("url") or f.get("affected_url")
                severity = f.get("severity", "info")
                owasp = f.get("owasp")
                cwe = f.get("cwe")
                impact = f.get("impact")
                remediation = f.get("remediation")
                recommendation = f.get("recommendation")

                if not title:
                    if str(vuln_type or "").lower() == "confirmed_bola_candidate":
                        title = "Broken Object Level Authorization (BOLA)"
                    elif str(vuln_type or "").lower() == "auth_diff":
                        title = "Potential Broken Access Control"
                    elif vuln_type:
                        title = str(vuln_type).replace("_", " ").title()

                if str(vuln_type or "").lower() in auth_related_types:
                    title = auth_title
                    summary = auth_summary
                    description = auth_description
                    recommendation = auth_recommendation

                    if not owasp:
                        owasp = "OWASP API1:2023 Broken Object Level Authorization"

                    if not cwe:
                        cwe = "CWE-639"

                formatted_finding = {
                    "vuln_type": vuln_type,
                    "type": vuln_type,
                    "title": title,
                    "summary": summary,
                    "description": description,
                    "severity": severity,
                    "parameter": f.get("parameter"),
                    "url": url,
                    "affected_url": f.get("affected_url") or url,
                    "confidence": f.get("confidence", 0.5),
                    "risk_score": f.get("risk_score", 0),
                    "payload": f.get("payload"),
                    "evidence": f.get("evidence"),
                    "impact": impact,
                    "remediation": remediation,
                    "owasp": owasp,
                    "cwe": cwe,
                    "recommendation": recommendation,
                    "reproduction": f.get("reproduction"),
                    "scan_id": self.scan_id,
                    "timestamp": self.timestamp
                }
                if str(vuln_type or "").lower() in auth_related_types:
                    evidence = formatted_finding.get("evidence") or {}
                    status_user_a = f.get("status_user_a")
                    status_user_b = f.get("status_user_b")
                    similarity = f.get("similarity")
                    length_delta = f.get("length_delta")
                    auth_context_validation = f.get("auth_context_validation")
                    validation_status = f.get("validation_status")
                    validation_reason = f.get("validation_reason")
                    evidence_summary = dict(f.get("evidence_summary") or {})

                    if isinstance(evidence, dict):
                        if status_user_a is None:
                            status_user_a = evidence.get("status_user_a") or evidence.get("user_a_status")
                        if status_user_b is None:
                            status_user_b = evidence.get("status_user_b") or evidence.get("user_b_status")
                        if similarity is None:
                            similarity = evidence.get("similarity")
                        if length_delta is None:
                            length_delta = evidence.get("length_delta")
                            if length_delta is None:
                                length_delta = evidence.get("delta")
                        if not auth_context_validation:
                            auth_context_validation = evidence.get("auth_context_validation")
                        if not validation_status:
                            validation_status = evidence.get("validation_status")
                        if not validation_reason:
                            validation_reason = evidence.get("validation_reason")

                    if not validation_status:
                        _, validation_status, validation_reason = _auth_validation_decision(f)
                        if validation_status == "not_applicable":
                            validation_status = "validated"

                    formatted_finding["status_user_a"] = status_user_a
                    formatted_finding["status_user_b"] = status_user_b
                    formatted_finding["similarity"] = similarity
                    formatted_finding["length_delta"] = length_delta
                    formatted_finding["auth_context_validation"] = auth_context_validation
                    formatted_finding["validation_status"] = validation_status
                    formatted_finding["validation_reason"] = validation_reason

                    if status_user_a is not None:
                        evidence_summary["status_user_a"] = status_user_a
                    if status_user_b is not None:
                        evidence_summary["status_user_b"] = status_user_b
                    if similarity is not None:
                        evidence_summary["similarity"] = similarity
                    if length_delta is not None:
                        evidence_summary["length_delta"] = length_delta
                    if auth_context_validation:
                        evidence_summary["auth_context_validation"] = auth_context_validation
                    if validation_status:
                        evidence_summary["validation_status"] = validation_status
                    if validation_reason:
                        evidence_summary["validation_reason"] = validation_reason

                    if isinstance(evidence, dict):
                        evidence["validation_status"] = validation_status
                        if validation_reason:
                            evidence["validation_reason"] = validation_reason
                        evidence["reportability"] = (
                            "client_reportable"
                            if validation_status == "validated"
                            else "suppressed"
                        )
                        formatted_finding["evidence"] = evidence

                    formatted_finding["evidence_summary"] = evidence_summary
                formatted.append(formatted_finding)
            else:
                vuln_type = getattr(f, "vuln_type", None) or getattr(f, "type", None)
                title = getattr(f, "title", None)
                raw_summary = getattr(f, "summary", None)
                raw_description = getattr(f, "description", None)
                summary = raw_summary or raw_description
                description = raw_description or raw_summary
                url = getattr(f, "url", None) or getattr(f, "affected_url", None)
                severity = getattr(f, "severity", "info")
                owasp = getattr(f, "owasp", None)
                cwe = getattr(f, "cwe", None)
                impact = getattr(f, "impact", None)
                remediation = getattr(f, "remediation", None)
                recommendation = getattr(f, "recommendation", None)

                if not title:
                    if str(vuln_type or "").lower() == "confirmed_bola_candidate":
                        title = "Broken Object Level Authorization (BOLA)"
                    elif str(vuln_type or "").lower() == "auth_diff":
                        title = "Potential Broken Access Control"
                    elif vuln_type:
                        title = str(vuln_type).replace("_", " ").title()

                if str(vuln_type or "").lower() in auth_related_types:
                    title = auth_title
                    summary = auth_summary
                    description = auth_description
                    recommendation = auth_recommendation

                    if not owasp:
                        owasp = "OWASP API1:2023 Broken Object Level Authorization"

                    if not cwe:
                        cwe = "CWE-639"

                formatted_finding = {
                    "vuln_type": vuln_type,
                    "type": vuln_type,
                    "title": title,
                    "summary": summary,
                    "description": description,
                    "severity": severity,
                    "parameter": getattr(f, "parameter", None),
                    "url": url,
                    "affected_url": getattr(f, "affected_url", None) or url,
                    "confidence": getattr(f, "confidence", 0.5),
                    "risk_score": getattr(f, "risk_score", 0),
                    "payload": getattr(f, "payload", None),
                    "evidence": getattr(f, "evidence", None),
                    "impact": impact,
                    "remediation": remediation,
                    "owasp": owasp,
                    "cwe": cwe,
                    "recommendation": recommendation,
                    "reproduction": getattr(f, "reproduction", None),
                    "scan_id": self.scan_id,
                    "timestamp": self.timestamp
                }
                if str(vuln_type or "").lower() in auth_related_types:
                    evidence = formatted_finding.get("evidence") or {}
                    status_user_a = getattr(f, "status_user_a", None)
                    status_user_b = getattr(f, "status_user_b", None)
                    similarity = getattr(f, "similarity", None)
                    length_delta = getattr(f, "length_delta", None)
                    auth_context_validation = getattr(f, "auth_context_validation", None)
                    validation_status = getattr(f, "validation_status", None)
                    validation_reason = getattr(f, "validation_reason", None)
                    evidence_summary = dict(getattr(f, "evidence_summary", None) or {})

                    if isinstance(evidence, dict):
                        if status_user_a is None:
                            status_user_a = evidence.get("status_user_a") or evidence.get("user_a_status")
                        if status_user_b is None:
                            status_user_b = evidence.get("status_user_b") or evidence.get("user_b_status")
                        if similarity is None:
                            similarity = evidence.get("similarity")
                        if length_delta is None:
                            length_delta = evidence.get("length_delta")
                            if length_delta is None:
                                length_delta = evidence.get("delta")
                        if not auth_context_validation:
                            auth_context_validation = evidence.get("auth_context_validation")
                        if not validation_status:
                            validation_status = evidence.get("validation_status")
                        if not validation_reason:
                            validation_reason = evidence.get("validation_reason")

                    if not validation_status:
                        _, validation_status, validation_reason = _auth_validation_decision(f)
                        if validation_status == "not_applicable":
                            validation_status = "validated"

                    formatted_finding["status_user_a"] = status_user_a
                    formatted_finding["status_user_b"] = status_user_b
                    formatted_finding["similarity"] = similarity
                    formatted_finding["length_delta"] = length_delta
                    formatted_finding["auth_context_validation"] = auth_context_validation
                    formatted_finding["validation_status"] = validation_status
                    formatted_finding["validation_reason"] = validation_reason

                    if status_user_a is not None:
                        evidence_summary["status_user_a"] = status_user_a
                    if status_user_b is not None:
                        evidence_summary["status_user_b"] = status_user_b
                    if similarity is not None:
                        evidence_summary["similarity"] = similarity
                    if length_delta is not None:
                        evidence_summary["length_delta"] = length_delta
                    if auth_context_validation:
                        evidence_summary["auth_context_validation"] = auth_context_validation
                    if validation_status:
                        evidence_summary["validation_status"] = validation_status
                    if validation_reason:
                        evidence_summary["validation_reason"] = validation_reason

                    if isinstance(evidence, dict):
                        evidence["validation_status"] = validation_status
                        if validation_reason:
                            evidence["validation_reason"] = validation_reason
                        evidence["reportability"] = (
                            "client_reportable"
                            if validation_status == "validated"
                            else "suppressed"
                        )
                        formatted_finding["evidence"] = evidence

                    formatted_finding["evidence_summary"] = evidence_summary
                formatted.append(formatted_finding)

        store.close()

        for f in formatted:

            vuln_type = str(f.get("vuln_type") or f.get("type") or "").lower()

            if vuln_type in auth_related_types:
                endpoint = (
                    f.get("affected_url")
                    or f.get("endpoint")
                    or f.get("url")
                    or ""
                )

                parameter = f.get("parameter") or f.get("location") or "id"

                payload = f.get("payload")
                evidence = f.get("evidence") or {}

                tested_value = None
                evidence_summary = f.get("evidence_summary") or {}

                if isinstance(evidence, dict):
                    tested_value = (
                        evidence.get("tested_value")
                        or evidence.get("value")
                        or payload
                    )

                    status_user_a = (
                        evidence.get("status_user_a")
                        or evidence.get("user_a_status")
                        or f.get("status_user_a")
                        or evidence_summary.get("status_user_a")
                    )
                    status_user_b = (
                        evidence.get("status_user_b")
                        or evidence.get("user_b_status")
                        or f.get("status_user_b")
                        or evidence_summary.get("status_user_b")
                    )
                    user_a_length = (
                        evidence.get("user_a_length")
                        or f.get("user_a_length")
                    )
                    user_b_length = (
                        evidence.get("user_b_length")
                        or f.get("user_b_length")
                    )
                    similarity = (
                        evidence.get("similarity")
                        if evidence.get("similarity") is not None
                        else f.get("similarity")
                    )
                    length_delta = (
                        evidence.get("length_delta")
                        if evidence.get("length_delta") is not None
                        else evidence.get("length_difference")
                    )
                    if length_delta is None:
                        length_delta = (
                            f.get("length_delta")
                            if f.get("length_delta") is not None
                            else evidence_summary.get("length_delta")
                        )
                else:
                    tested_value = payload
                    status_user_a = f.get("status_user_a") or evidence_summary.get("status_user_a")
                    status_user_b = f.get("status_user_b") or evidence_summary.get("status_user_b")
                    user_a_length = f.get("user_a_length")
                    user_b_length = f.get("user_b_length")
                    similarity = (
                        f.get("similarity")
                        if f.get("similarity") is not None
                        else evidence_summary.get("similarity")
                    )
                    length_delta = (
                        f.get("length_delta")
                        if f.get("length_delta") is not None
                        else evidence_summary.get("length_delta")
                    )

                status_user_a_text = status_user_a if status_user_a is not None else "unknown"
                status_user_b_text = status_user_b if status_user_b is not None else "unknown"
                user_a_length_text = user_a_length if user_a_length is not None else "unknown"
                user_b_length_text = user_b_length if user_b_length is not None else "unknown"
                similarity_text = similarity if similarity is not None else "unknown"
                length_delta_text = length_delta if length_delta is not None else "unknown"

                if tested_value:
                    if f"?{parameter}=" not in endpoint and f"&{parameter}=" not in endpoint:
                        if "?" in endpoint:
                            endpoint_with_param = f"{endpoint}&{parameter}={tested_value}"
                        else:
                            endpoint_with_param = f"{endpoint}?{parameter}={tested_value}"
                    else:
                        endpoint_with_param = endpoint
                else:
                    endpoint_with_param = endpoint

                status_user_a_text = status_user_a if status_user_a is not None else "unknown"
                status_user_b_text = status_user_b if status_user_b is not None else "unknown"
                user_a_length_text = user_a_length if user_a_length is not None else "unknown"
                user_b_length_text = user_b_length if user_b_length is not None else "unknown"
                similarity_text = similarity if similarity is not None else "unknown"
                length_delta_text = length_delta if length_delta is not None else "unknown"

                f["request_example"] = (
                    f"GET {endpoint_with_param}\n"
                    "Authorization: Bearer <USER_A_TOKEN>"
                )

                f["response_example"] = (
                    "User A:\n"
                    f"- Status: {status_user_a_text}\n"
                    f"- Response length: {user_a_length_text}\n\n"
                    "User B:\n"
                    f"- Status: {status_user_b_text}\n"
                    f"- Response length: {user_b_length_text}\n\n"
                    "Comparison:\n"
                    f"- Length delta: {length_delta_text}\n"
                    f"- Similarity: {similarity_text}"
                )

                f["reproduction_steps"] = [
                    f"Authenticate as User A and capture a valid bearer token (<USER_A_TOKEN>).",
                    f"Send a GET request to {endpoint_with_param} using Authorization: Bearer <USER_A_TOKEN>.",
                    f"Observe response for User A: Status {status_user_a_text}, Length {user_a_length_text}.",
                    f"Authenticate as User B and capture a valid bearer token (<USER_B_TOKEN>).",
                    f"Send the same GET request to {endpoint_with_param} using Authorization: Bearer <USER_B_TOKEN>.",
                    f"Observe response for User B: Status {status_user_b_text}, Length {user_b_length_text}.",
                    f"Compare responses: Length delta {length_delta_text}, Similarity {similarity_text}.",
                    f"If User B accesses data belonging to User A, Broken Object Level Authorization is confirmed."
                ]

            if vuln_type in ("auth_diff", "idor"):
                evidence = f.get("evidence") or {}
                length_diff = 0

                if isinstance(evidence, dict):
                    length_diff = (
                        evidence.get("length_difference")
                        or evidence.get("len_diff")
                        or evidence.get("length_diff")
                        or 0
                    )

                if length_diff < 1000:
                    f["severity"] = "High"
                    f["title"] = "Potential Broken Object Level Authorization (BOLA / IDOR)"
                    f["summary"] = (
                        "The application returned different authenticated responses for manipulated "
                        "object identifiers, but the evidence is moderate and requires manual validation."
                    )

                else:
                    f["severity"] = "Critical"
                    f["title"] = "Broken Object Level Authorization (BOLA)"

            elif vuln_type == "confirmed_bola_candidate":
                f["severity"] = "Critical"
                f["title"] = "Broken Object Level Authorization (BOLA)"

        severity_order = {
            "critical": 0,
            "high": 1,
            "medium": 2,
            "low": 3,
            "info": 4,
            "informational": 4,
            "unknown": 5,
        }

        formatted.sort(
            key=lambda finding: (
                severity_order.get(
                    str(finding.get("severity") or "unknown").lower(),
                    99
                ),
                str(finding.get("vuln_type") or finding.get("type") or "").lower(),
                str(finding.get("affected_url") or finding.get("url") or "").lower(),
                str(finding.get("parameter") or "").lower(),
                str(finding.get("title") or "").lower(),
                str(finding.get("payload") or "")
            )
        )

        return formatted
