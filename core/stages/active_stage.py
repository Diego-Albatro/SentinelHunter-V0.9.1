# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# ActiveStage is validated and stable.
# ParamDiscovery + API handling finalized.
# Any change must be explicitly approved.
# ==========================================

from urllib.parse import urlparse, parse_qs, parse_qsl, urlencode, urlunparse, quote
import threading
from concurrent.futures import ThreadPoolExecutor
import base64
import copy
import json
import re
import time
import uuid

from core.request_budget import RequestBudget
from core.adaptive_profile import AdaptiveScanProfile
from core.utils.response_normalizer import normalize_body
from core.oob.ssrf import SSRFDetector
from core.oob.rce import RCEDetector
from core.os_detector import OSDetector
from core.sql_evasion import SQLEvasionEngine
from core.dom_xss import DOMXSSDetector
from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk
from core.adaptive_diff import AdaptiveResponseDiff
from core.logger import log_info
from core.param_discovery import ParamDiscovery
from concurrent.futures import as_completed
from core.response_cluster import ResponseCluster, ResponseFingerprint as ClusterFP
from core.fingerprint import ResponseFingerprint as BodyFingerprint
from core.form_parser import FormParser
from core.js_secret_extractor import JSSecretExtractor
from core.param_risk_ranker import ParamRiskRanker
from core.idor_detector import IDORDetector
from core.waf_bypass import WAFBypassEngine
from core.modules.open_redirect import OpenRedirectModule
from core.stages.passive_stage import PassiveStage

try:
    from core.param_fuzz_weighting import rank_params
except Exception:
    rank_params = None


# ==========================================================
# CONSTANTS
# ==========================================================

LFI_INDICATORS = [
    "root:x:",
    "/bin/bash",
    "[extensions]",
    "boot loader"
]

SQL_ERROR_KEYWORDS = [
    "mysql_fetch",
    "sqlite error",
    "postgresql",
    "sqlstate",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "ora-"
]
SQL_GENERIC_ERROR_HINTS = [
    "sql syntax",
    "syntax error",
    "database error",
    "query failed"
]
WAF_BLOCK_STATUS_CODES = {403, 406, 429}
WAF_BLOCK_BODY_HINTS = [
    "access denied",
    "forbidden",
    "request blocked",
    "blocked by security",
    "malicious request",
    "web application firewall",
    "firewall"
]

BOOLEAN_THRESHOLD = 0.15
TIME_DELAY_THRESHOLD = 3


def isolate_params(original_params, target_param, payload):

    new_params = dict(original_params)
    new_params[target_param] = payload

    return new_params


def build_params(base_params, target_param, payload, default="1"):
    """
    Build minimal param set starting from original URL params.
    Only mutate target_param.
    """
    new_params = {}

    for k, v in base_params.items():
        if isinstance(v, list):
            new_params[k] = v.copy()
        else:
            new_params[k] = [v]

    if target_param not in new_params:
        new_params[target_param] = [default]

    new_params[target_param] = [payload]

    return new_params


def rank_param_names(param_names, source="", reflected=False, context=""):
    ordered_names = list(dict.fromkeys(
        str(name).strip()
        for name in list(param_names or [])
        if str(name or "").strip()
    ))

    if not ordered_names or rank_params is None:
        return ordered_names, {"high": 0, "medium": 0, "low": 0}

    ranked_entries = rank_params([
        {
            "name": name,
            "source": source,
            "reflected": reflected,
            "context": context,
        }
        for name in ordered_names
    ])

    ranked_names = []
    counts = {"high": 0, "medium": 0, "low": 0}

    for entry in ranked_entries:
        name = str(entry.get("name") or "").strip()
        if not name or name in ranked_names:
            continue

        ranked_names.append(name)
        priority = str(entry.get("fuzz_priority") or "low").lower()
        if priority not in counts:
            priority = "low"
        counts[priority] += 1

    if len(ranked_names) != len(ordered_names):
        return ordered_names, {"high": 0, "medium": 0, "low": 0}

    return ranked_names, counts


def decode_base64(data):
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def is_json_scalar(value):
    return value is None or isinstance(value, (str, int, float, bool))


def format_json_path(path_tokens):
    formatted = ""

    for token in path_tokens:
        if isinstance(token, int):
            formatted += f"[{token}]"
        else:
            if formatted:
                formatted += "."
            formatted += str(token)

    return formatted


def get_json_path_value(payload, path_tokens):
    current = payload

    for token in path_tokens:
        current = current[token]

    return current


def clone_json_with_mutation(payload, path_tokens, replacement):
    mutated = copy.deepcopy(payload)
    current = mutated

    for token in path_tokens[:-1]:
        current = current[token]

    current[path_tokens[-1]] = replacement
    return mutated


def iter_json_mutation_targets(payload, path=()):

    if is_json_scalar(payload):
        if path:
            yield path
        return

    if isinstance(payload, dict):
        for key, value in payload.items():
            next_path = path + (str(key),)

            if is_json_scalar(value):
                yield next_path
            elif isinstance(value, dict):
                yield from iter_json_mutation_targets(value, next_path)
            elif isinstance(value, list) and all(is_json_scalar(item) for item in value):
                for index, _ in enumerate(value):
                    yield next_path + (index,)
        return

    if isinstance(payload, list) and all(is_json_scalar(item) for item in payload):
        for index, _ in enumerate(payload):
            yield path + (index,)


def normalize_content_type(value):

    if not value:
        return ""

    return value.split(";", 1)[0].strip().lower()


def classify_form_content_type(form):
    declared_type = normalize_content_type(
        form.get("content_type") or form.get("enctype")
    )

    if form.get("has_file_input") or declared_type == "multipart/form-data":
        return "multipart"

    if declared_type in ("", "application/x-www-form-urlencoded"):
        return "form"

    return "unsupported"


def get_form_mutation_strategy(form):
    content_type_class = classify_form_content_type(form)

    if content_type_class == "form":
        return "form-parameter-mutation"

    if content_type_class == "multipart":
        return "metadata-only-multipart-skip"

    return "skip-unsupported-form-encoding"


def build_form_request_kwargs(form, form_data):
    strategy = get_form_mutation_strategy(form)

    if strategy != "form-parameter-mutation":
        return None

    return {
        "data": form_data,
        "headers": {
            "Content-Type": "application/x-www-form-urlencoded"
        }
    }


def classify_sql_error_signal(baseline_body, response_body, baseline_status, response_status):
    baseline_lower = (baseline_body or "").lower()
    response_lower = (response_body or "").lower()

    if not response_lower:
        return None, "empty_response"

    if response_status is None:
        return None, "missing_status"

    if response_lower == baseline_lower and response_status == baseline_status:
        return None, "identical_to_baseline"

    for keyword in SQL_ERROR_KEYWORDS:
        if keyword in response_lower:
            if keyword in baseline_lower:
                return None, "baseline_repeated_db_marker"

            return keyword, None

    for hint in SQL_GENERIC_ERROR_HINTS:
        if hint in response_lower and hint not in baseline_lower:
            return None, "generic_sql_text_only"

    if response_status >= 500:
        return None, "unstable_server_error"

    return None, "no_new_db_marker"


def log_sqli_validation(stage, subject, outcome, detail):
    log_info(f"[SQLi] {stage} {outcome} for {subject}: {detail}")


def assess_ssti_response(
    baseline_body,
    response_body,
    baseline_status,
    response_status,
    payload,
    expression,
    prefix,
    suffix,
    expected
):
    baseline_lower = (baseline_body or "").lower()
    body = response_body or ""
    body_lower = body.lower()
    payload_lower = (payload or "").lower()
    expression_lower = (expression or "").lower()
    prefix_lower = (prefix or "").lower()
    suffix_lower = (suffix or "").lower()
    expected_lower = (expected or "").lower()

    if not body_lower:
        return None, "empty_response"

    if response_status is None:
        return None, "missing_status"

    if body_lower == baseline_lower and response_status == baseline_status:
        return None, "identical_to_baseline"

    if prefix_lower in baseline_lower or suffix_lower in baseline_lower:
        return None, "baseline_contains_wrapper_marker"

    if payload_lower in body_lower or expression_lower in body_lower:
        return None, "template_expression_reflected"

    eval_pattern = re.compile(
        rf"{re.escape(prefix_lower)}.{{0,24}}{re.escape(expected_lower)}.{{0,24}}{re.escape(suffix_lower)}",
        re.IGNORECASE | re.DOTALL
    )

    match = eval_pattern.search(body_lower)
    if match:
        evidence = body[max(0, match.start() - 40): min(len(body), match.end() + 40)]
        return evidence.strip(), None

    if expected_lower in body_lower and expected_lower not in baseline_lower:
        return None, "expected_value_without_wrapper_context"

    if prefix_lower in body_lower or suffix_lower in body_lower:
        return None, "wrapper_markers_without_evaluated_result"

    return None, "no_template_evaluation"


def log_ssti_validation(subject, outcome, detail):
    log_info(f"[SSTI] {outcome} for {subject}: {detail}")


def log_waf_retry(stage, subject, outcome, detail):
    log_info(f"[WAF] {stage} {outcome} for {subject}: {detail}")


def classify_waf_block_signal(baseline_status, baseline_body, response):
    if response is None:
        return "missing_response"

    response_status = response.get("status_code")
    response_body = response.get("body", "") or ""
    response_lower = response_body.lower()
    baseline_lower = (baseline_body or "").lower()

    if response_status in WAF_BLOCK_STATUS_CODES and response_status != baseline_status:
        return f"blocked_status_{response_status}"

    for hint in WAF_BLOCK_BODY_HINTS:
        if hint in response_lower and hint not in baseline_lower:
            return f"block_keyword={hint}"

    return None


def response_header_value(response, header_name):
    expected = str(header_name or "").strip().lower()
    for key, value in ((response or {}).get("headers") or {}).items():
        if str(key).strip().lower() == expected:
            return value
    return ""


def is_browser_executable_xss_response(response):
    content_type = normalize_content_type(response_header_value(response, "Content-Type"))
    if not content_type:
        return True

    return content_type in {
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
    }


def validate_reflected_xss_payload(context, unique_marker, candidate_payload, candidate_body):
    lower_candidate_body = (candidate_body or "").lower()

    if context == "script":
        valid = candidate_payload.lower() in lower_candidate_body
        if not valid:
            return False, "script payload not reflected as expected"
    elif context in ("attribute", "html"):
        valid = f"<script>{unique_marker}</script>".lower() in lower_candidate_body
        if not valid:
            return False, "script tag payload not reflected as expected"
    else:
        valid = unique_marker.lower() in lower_candidate_body
        if not valid:
            return False, "marker not reflected after payload"

    if valid and "&lt;script" in lower_candidate_body:
        return False, "script payload was HTML-escaped"

    if valid and "<!--" in lower_candidate_body and unique_marker.lower() in lower_candidate_body:
        return False, "payload reflected inside HTML comment"

    return True, None


def classify_xss_waf_retry_reason(
    baseline_status,
    baseline_body,
    probe_body,
    response,
    context,
    unique_marker,
    failure_reason
):
    block_reason = classify_waf_block_signal(baseline_status, baseline_body, response)
    if block_reason:
        return block_reason

    if failure_reason not in (
        "script payload not reflected as expected",
        "script tag payload not reflected as expected",
        "marker not reflected after payload"
    ):
        return None

    probe_lower = (probe_body or "").lower()
    candidate_lower = ((response or {}).get("body", "") or "").lower()
    marker_lower = unique_marker.lower()

    if marker_lower not in probe_lower:
        return None

    if marker_lower not in candidate_lower:
        return "marker_suppressed_after_reflection"

    if context in ("attribute", "html") and "<script" not in candidate_lower:
        return "script_tag_suppressed_after_reflection"

    return None


def build_xss_waf_retry_variants(payload, detected_waf=None):
    variants = []
    seen_payloads = set()

    def add_variant(label, value):
        if not value or value == payload or value in seen_payloads:
            return
        seen_payloads.add(value)
        variants.append((label, value))

    if detected_waf:
        add_variant(
            f"detected_waf_{detected_waf}",
            WAFBypassEngine.mutate(payload, detected_waf)
        )

    if "<script>" in payload.lower():
        mixed_case = re.sub(r"(?i)<script>", "<ScRiPt>", payload)
        mixed_case = re.sub(r"(?i)</script>", "</ScRiPt>", mixed_case)
        add_variant("mixed_case_script", mixed_case)

    add_variant("double_urlencode", quote(payload, safe=""))

    return variants[:2]


# ==========================================================
# ACTIVE STAGE
# ==========================================================

class ActiveStage:
    BALANCED_URL_TIME_CAP_SECONDS = 10
    BALANCED_URL_REQUEST_TIMEOUT_SECONDS = 5
    BALANCED_API_REQUEST_TIMEOUT_SECONDS = 4
    VOLATILE_RESPONSE_HEADERS = {
        "date",
        "content-length",
        "etag",
        "cf-ray",
        "x-request-id",
        "x-amz-cf-id",
        "x-amzn-trace-id",
        "set-cookie"
    }

    def __init__(self, attacker_host, mode="quick", aggressive_ssrf=False):
        self.attacker_host = attacker_host
        self.mode = mode
        self.aggressive_ssrf = aggressive_ssrf

        # Ensure attribute always exists
        self.detected_os = None

        # Thread-safe finding aggregation
        self.lock = threading.Lock()

        # Worker limits per mode
        if self.mode == "quick":
            self.max_workers = 3
        elif self.mode == "balanced":
            self.max_workers = 4
        else:
            self.max_workers = 6

    # ==========================================================
    # HEADER INJECTION DETECTION
    # ==========================================================

    def _normalize_header_map(self, headers):
        normalized = {}

        for key, value in (headers or {}).items():
            normalized[str(key).strip().lower()] = [str(value).strip()]

        return normalized

    def _format_header_values(self, values):
        if not values:
            return "<absent>"

        joined = " | ".join(str(value) for value in values)
        if len(joined) > 140:
            return joined[:137] + "..."

        return joined

    def _summarize_header_changes(self, baseline_headers, control_headers, new_headers):
        baseline_norm = self._normalize_header_map(baseline_headers)
        control_norm = self._normalize_header_map(control_headers)
        new_norm = self._normalize_header_map(new_headers)
        changes = []

        for key in sorted(set(new_norm.keys()) | set(baseline_norm.keys())):
            if key in self.VOLATILE_RESPONSE_HEADERS:
                continue

            baseline_values = baseline_norm.get(key, [])
            control_values = control_norm.get(key, [])
            new_values = new_norm.get(key, [])

            if new_values == baseline_values or new_values == control_values:
                continue

            changes.append({
                "header": key,
                "baseline": self._format_header_values(baseline_values),
                "control": self._format_header_values(control_values),
                "new": self._format_header_values(new_values)
            })

        return changes

    def header_injection_detected(
        self,
        baseline_headers,
        control_headers,
        new_headers,
        injected_header_name,
        injected_header_value
    ):
        baseline_norm = self._normalize_header_map(baseline_headers)
        control_norm = self._normalize_header_map(control_headers)
        new_norm = self._normalize_header_map(new_headers)
        target_key = injected_header_name.lower()
        target_value = injected_header_value.lower()

        for value in new_norm.get(target_key, []):
            lower_value = value.lower()
            baseline_has = any(target_value in existing.lower() for existing in baseline_norm.get(target_key, []))
            control_has = any(target_value in existing.lower() for existing in control_norm.get(target_key, []))

            if target_value in lower_value and not baseline_has and not control_has:
                return {
                    "confirmed": True,
                    "reason": "exact_injected_header",
                    "observed_header": injected_header_name,
                    "observed_value": value,
                    "delta": (
                        f"{injected_header_name}: baseline={self._format_header_values(baseline_norm.get(target_key, []))} "
                        f"control={self._format_header_values(control_norm.get(target_key, []))} "
                        f"new={self._format_header_values([value])}"
                    ),
                    "changed_headers": []
                }

        for key, values in new_norm.items():
            if key in self.VOLATILE_RESPONSE_HEADERS:
                continue

            for value in values:
                lower_value = value.lower()
                baseline_has = any(target_value in existing.lower() for existing in baseline_norm.get(key, []))
                control_has = any(target_value in existing.lower() for existing in control_norm.get(key, []))

                if target_value in lower_value and not baseline_has and not control_has:
                    return {
                        "confirmed": True,
                        "reason": "controlled_header_value_change",
                        "observed_header": key,
                        "observed_value": value,
                        "delta": (
                            f"{key}: baseline={self._format_header_values(baseline_norm.get(key, []))} "
                            f"control={self._format_header_values(control_norm.get(key, []))} "
                            f"new={self._format_header_values([value])}"
                        ),
                        "changed_headers": []
                    }

        changed_headers = self._summarize_header_changes(
            baseline_headers,
            control_headers,
            new_headers
        )

        if changed_headers:
            return {
                "confirmed": False,
                "reason": "ambiguous_header_change",
                "observed_header": None,
                "observed_value": None,
                "delta": None,
                "changed_headers": changed_headers
            }

        return {
            "confirmed": False,
            "reason": "no_header_impact",
            "observed_header": None,
            "observed_value": None,
            "delta": None,
            "changed_headers": []
        }

    # ==========================================================
    # XSS CONTEXT DETECTION
    # ==========================================================

    def detect_xss_context(self, body, marker):
        lower_body = body.lower()
        lower_marker = marker.lower()

        indices = []
        start = 0

        # 🔹 Instance mapping — detect multiple reflections
        while True:
            index = lower_body.find(lower_marker, start)
            if index == -1:
                break
            indices.append(index)
            start = index + len(lower_marker)

        if not indices:
            return None, None  # no context, no escape signature

        contexts = []
        escaped = False

        for index in indices:

            snippet = lower_body[max(0, index - 200): index + 200]

            # 🔹 Escape signature detection
            if f"&lt;{lower_marker}&gt;" in snippet or "&quot;" in snippet:
                escaped = True

            if "<script" in snippet and "</script>" in snippet:
                contexts.append("script")
            elif '="' in snippet or "='" in snippet:
                contexts.append("attribute")
            elif "<!--" in snippet and "-->" in snippet:
                contexts.append("comment")
            else:
                contexts.append("html")

        # Prioritize highest execution context
        if "script" in contexts:
            final_context = "script"
        elif "attribute" in contexts:
            final_context = "attribute"
        elif "html" in contexts:
            final_context = "html"
        else:
            final_context = contexts[0]

        return final_context, escaped

    def classify_active_target(self, target, response_headers=None):
        path = urlparse(target).path.lower()

        static_exts = (
            ".js", ".css", ".png", ".jpg", ".jpeg", ".gif",
            ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
            ".map", ".webp", ".mp4", ".mp3", ".pdf"
        )

        content_type = normalize_content_type(
            (response_headers or {}).get("Content-Type", "")
        )

        if path.endswith(static_exts):
            return "static"

        if (
            path.endswith(".json")
            or path == "/api"
            or path.startswith("/api/")
            or "/api/" in path
            or content_type == "application/json"
            or content_type.endswith("+json")
        ):
            return "api"

        return "html"

    def should_skip_active_target(self, target, response_headers=None):
        return self.classify_active_target(target, response_headers) == "static"



    # ==========================================================
    # MAIN EXECUTION
    # ==========================================================

    def execute(self, target, profile, request_engine):

        findings = []
        seen_fingerprints = set()
        scan_url_batch_size = int(getattr(profile, "scan_url_batch_size", 0) or 0)
        is_single_url_batch = scan_url_batch_size == 1
        target_kind = self.classify_active_target(target)

        if target_kind == "static":
            log_info("[Active] Skipped static asset active scan")
            return findings

        active_request_engine = request_engine.clone()
        reduced_api_scan = self.mode == "balanced" and target_kind == "api"

        if self.mode == "balanced":
            active_request_engine.timeout = min(
                getattr(active_request_engine, "timeout", 10),
                self.BALANCED_URL_REQUEST_TIMEOUT_SECONDS
            )
            active_request_engine.retries = 0

        if reduced_api_scan:
            log_info("[Active] Reduced scan for API endpoint")
            active_request_engine.timeout = min(
                getattr(active_request_engine, "timeout", 10),
                self.BALANCED_API_REQUEST_TIMEOUT_SECONDS
            )
            active_request_engine.retries = 0

        url_scan_started_at = time.monotonic()
        url_time_budget_seconds = None
        if self.mode == "balanced":
            url_time_budget_seconds = self.BALANCED_URL_TIME_CAP_SECONDS

        budget_log_state = {"logged": False}
        budget_log_lock = threading.Lock()

        def time_budget_reached():
            if self.mode != "balanced" or url_time_budget_seconds is None:
                return False

            if (time.monotonic() - url_scan_started_at) < url_time_budget_seconds:
                return False

            with budget_log_lock:
                if not budget_log_state["logged"]:
                    log_info("[Active] Time cap reached for URL, moving on")
                    budget_log_state["logged"] = True

            return True

        parsed = urlparse(target)


        # params that truly exist on the URL
        base_params = parse_qs(parsed.query, keep_blank_values=True)

        # working params used for deciding which params to test
        params = {}

        # ==========================================
        # NEW: Initialize Request Budget (ADDITIVE)
        # ==========================================
        budget = RequestBudget(self.mode)
        if reduced_api_scan:
            budget.max_requests = min(budget.max_requests, 60)

        # ==========================================
        # NEW: Safe request wrapper (ADDITIVE)
        # ==========================================
        def safe_get(url):
            if time_budget_reached():
                return None

            if not budget.allow():
                return None

            try:
                try:
                    response = active_request_engine.get(url, use_cache=False)
                except TypeError:
                    response = active_request_engine.get(url)

                time.sleep(0.02)
                return response

            except Exception:
                return None

        def safe_post(url, **kwargs):
            if time_budget_reached():
                return None

            if not budget.allow():
                return None

            try:
                return active_request_engine.post(url, **kwargs)
            except Exception:
                return None

        # ==========================================
        # Baseline request (NOW GUARDED)
        # ==========================================
        baseline_response = safe_get(target)

        if baseline_response is None:
            return findings

        response_headers = baseline_response.get("headers") or {}
        content_type = (
            response_headers.get("Content-Type")
            or response_headers.get("content-type")
            or ""
        ).lower()

        is_json_response = "application/json" in content_type
        target_lower = str(target or "").lower()
        is_api_path = (
            "/api/" in target_lower
            or target_lower.endswith("/api")
            or "/rest/" in target_lower
            or target_lower.endswith("/rest")
            or "/graphql" in target_lower
        )
        baseline_forms = []
        form_params = []

        baseline_forms = FormParser.extract_forms(
            baseline_response.get("body", "") or "",
            target
        ) or []

        for form in baseline_forms:
            for name in form.get("params") or []:
                name = str(name or "").strip()
                if name and name not in form_params:
                    form_params.append(name)

        has_form_params = bool(form_params)

        # ==========================================
        # PARAMETER DISCOVERY / SELECTION
        # ==========================================

        try:

            real_params = list(dict.fromkeys(
                key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)
            ))
            has_query_params = bool(real_params)
            response_body = str((baseline_response or {}).get("body") or "").lower()

            has_form_inputs = any(tag in response_body for tag in ("<input", "<textarea", "<select"))

            low_signal_page = (
                not real_params
                and not has_form_inputs
                and "?" not in str(target or "")
            )
            reduced_low_input_single_url = (
                is_single_url_batch
                and not real_params
                and not has_form_params
                and not is_json_response
                and not is_api_path
            )

            if self.mode == "quick":
                param_limit = 2
            elif self.mode == "balanced":
                param_limit = 3
            else:
                param_limit = 5

            if reduced_low_input_single_url:
                log_info("[Active] Reduced active scan due to low-input single URL")
                log_info("[Active] No parameters available for single-URL balanced validation")
                return findings

            # ------------------------------------------
            # If URL already has real params, use them directly
            # ------------------------------------------
            if real_params:

                # Real URL parameters are authoritative attack surface.
                # Respect mode caps before ranking/testing.
                ranked_real_params, _ = rank_param_names(
                    real_params,
                    source="url/query",
                    context=parsed.path
                )
                filtered = ranked_real_params[:param_limit]

                params = {p: base_params[p] for p in filtered if p in base_params}

                if filtered:
                    log_info(f"[Active] Using real URL parameters: {filtered}")

            # ------------------------------------------
            # If baseline HTML already exposed form params, use them directly
            # ------------------------------------------
            elif has_form_params:

                ranked_form_params, _ = rank_param_names(
                    form_params,
                    source="form",
                    context=parsed.path
                )
                filtered = ranked_form_params[:param_limit]

                params = {p: ["1"] for p in filtered}

                if filtered:
                    log_info(f"[Active] Using form parameters from baseline: {filtered}")

            # ------------------------------------------
            # Otherwise run parameter discovery
            # ------------------------------------------
            elif not is_json_response and not is_api_path and not low_signal_page:

                normalized_path = parsed.path.rstrip("/") or "/"
                cache_key = (parsed.netloc, normalized_path, self.mode)

                if not hasattr(ActiveStage, "_path_param_cache"):
                    ActiveStage._path_param_cache = {}

                if cache_key not in ActiveStage._path_param_cache:

                    discovery = ParamDiscovery(active_request_engine)

                    if self.mode == "quick":
                        discovered = discovery.discover(
                            target,
                            max_tests=6,
                            max_findings=2
                        ) or []
                    elif self.mode == "balanced":
                        if is_single_url_batch:
                            log_info("[Active] Reduced parameter discovery due to single-URL input")
                            discovered = discovery.discover(
                                target,
                                max_tests=4,
                                max_findings=1
                            ) or []
                        elif reduced_api_scan:
                            discovered = discovery.discover(
                                target,
                                max_tests=6,
                                max_findings=2
                            ) or []
                        else:
                            discovered = discovery.discover(
                                target,
                                max_tests=12,
                                max_findings=3
                            ) or []
                    else:
                        discovered = discovery.discover(
                            target,
                            max_tests=22,
                            max_findings=6
                        ) or []

                    ActiveStage._path_param_cache[cache_key] = discovered

                discovered_params = ActiveStage._path_param_cache[cache_key]

                ranked_discovered_params, _ = rank_param_names(
                    discovered_params,
                    source="url/query",
                    context=parsed.path
                )
                filtered = ranked_discovered_params[:param_limit]

                params = {p: ["1"] for p in filtered}

                if filtered:
                    log_info(f"[Active] Param discovery found: {filtered}")

        except Exception as e:
            log_info(f"[Active] Param discovery failed: {e}")


        def run_param_diff(url, params, request_func, baseline_response):
            if not params or not isinstance(params, dict) or len(params) > 3:
                return

            baseline_status = baseline_response.get("status_code")
            baseline_length = len(baseline_response.get("body", "") or "")

            for key, raw_value in list(params.items())[:3]:
                if isinstance(raw_value, list):
                    current_value = str(raw_value[0] or "") if raw_value else ""
                else:
                    current_value = str(raw_value or "")

                if not current_value.isdigit():
                    continue

                numeric_value = int(current_value)
                test_values = [
                    str(numeric_value + 1),
                    str(max(1, numeric_value - 1))
                ]
                seen_test_values = set()

                for test_value in test_values:
                    if test_value in seen_test_values or test_value == current_value:
                        continue

                    seen_test_values.add(test_value)
                    mutated_params = {}

                    for param_name, param_value in params.items():
                        if isinstance(param_value, list):
                            mutated_params[param_name] = param_value.copy()
                        else:
                            mutated_params[param_name] = [param_value]

                    mutated_params[key] = [test_value]
                    resp2 = request_func(url, params=mutated_params)
                    if resp2 is None:
                        continue

                    mutated_status = resp2.get("status_code")
                    mutated_length = len(resp2.get("body", "") or "")
                    status_changed = mutated_status != baseline_status
                    length_diff = abs(mutated_length - baseline_length)

                    if status_changed or length_diff > (baseline_length * 0.3):
                        log_info(
                            f"[DIFF] param={key} value={test_value} "
                            f"status={mutated_status} len_diff={length_diff}"
                        )
                        response_user_a = baseline_response
                        response_user_b = resp2

                        user_a_length = len(response_user_a.get("body") or "")
                        user_b_length = len(response_user_b.get("body") or "")

                        length_delta = abs(user_a_length - user_b_length)

                        if user_a_length > 0 and user_b_length > 0:
                            similarity = round(min(user_a_length, user_b_length) / max(user_a_length, user_b_length), 4)
                        else:
                            similarity = None

                        finding = Finding(
                            vuln_type="auth_diff",
                            url=url,
                            parameter=key,
                            severity="High",
                            confidence=0.8,
                            risk_score=calculate_risk(
                                get_base_score("high"),
                                0.8
                            ),
                            evidence={
                                "tested_value": test_value,
                                "status": response_user_a.get("status_code"),
                                "length_difference": length_diff,

                                "status_user_a": response_user_a.get("status_code"),
                                "status_user_b": response_user_b.get("status_code"),

                                "user_a_length": user_a_length,
                                "user_b_length": user_b_length,

                                "length_delta": length_delta,
                                "similarity": similarity,

                                "auth_context_validation": "multi_context_auth_observed"
                            }
                        )
                        findings.append(validate_finding(finding))

        def request_with_params(url, params=None):
            request_parsed = urlparse(url)
            request_query = urlencode(dict(params or {}), doseq=True)
            request_url = urlunparse(request_parsed._replace(query=request_query))
            return safe_get(request_url)


        try:
            if params and isinstance(params, dict):
                run_param_diff(target, params, request_with_params, baseline_response)
        except Exception:
            pass

        baseline_body = baseline_response.get("body", "")
        baseline_headers = baseline_response.get("headers", {})
        baseline_status = baseline_response.get("status_code")
        target_kind = self.classify_active_target(target, baseline_headers)

        ssrf_keywords = {
            "url",
            "uri",
            "path",
            "dest",
            "destination",
            "redirect",
            "redirect_uri",
            "redirect_url",
            "next",
            "return",
            "return_to",
            "return_url",
            "callback",
            "continue",
            "feed",
            "link",
            "image",
            "file"
        }

        rce_keywords = {
            "cmd",
            "exec",
            "command",
            "run",
            "shell",
            "process",
            "daemon",
            "host",
            "ip",
            "ping"
        }

        def is_ssrf_candidate_param(param_name, values=None):
            lower_name = str(param_name or "").lower()

            if lower_name in ssrf_keywords or any(keyword in lower_name for keyword in ssrf_keywords):
                return True

            for value in values or []:
                lower_value = str(value or "").strip().lower()

                if lower_value.startswith((
                    "http://",
                    "https://",
                    "//",
                    "file://",
                    "gopher://",
                    "ftp://"
                )):
                    return True

            return False

        real_query_params = {p.lower() for p in base_params.keys()}

        ssrf_query_candidates = [
            param for param, values in base_params.items()
            if is_ssrf_candidate_param(param, values)
        ]

        get_form_ssrf_targets = []

        for form in baseline_forms:
            candidate_form_params = [
                form_param for form_param in (form.get("params") or [])
                if is_ssrf_candidate_param(form_param)
            ]

            if not candidate_form_params or (form.get("method") or "").lower() != "get":
                continue

            for form_param in candidate_form_params:
                parsed_form_action = urlparse(form.get("action") or "")
                form_query = parse_qs(parsed_form_action.query, keep_blank_values=True)
                form_query[form_param] = ["https://example.com"]

                ssrf_form_url = urlunparse(parsed_form_action._replace(
                    query=urlencode(form_query, doseq=True)
                ))

                get_form_ssrf_targets.append((form_param, ssrf_form_url))

        should_run_ssrf = bool(ssrf_query_candidates or get_form_ssrf_targets)

        should_run_rce = any(
            param in rce_keywords or any(keyword in param for keyword in rce_keywords)
            for param in real_query_params
        )

        if self.mode == "balanced" and target_kind == "api":
            active_request_engine.timeout = min(
                getattr(active_request_engine, "timeout", 10),
                self.BALANCED_API_REQUEST_TIMEOUT_SECONDS
            )
            active_request_engine.retries = 0
            budget.max_requests = min(budget.max_requests, 60)
            url_time_budget_seconds = self.BALANCED_URL_TIME_CAP_SECONDS

            if not reduced_api_scan:
                log_info("[Active] Reduced scan for API endpoint")
                reduced_api_scan = True

        if is_single_url_batch and not params:
            log_info("[Active] Reduced active scan due to low-input single URL")
            log_info("[Active] No parameters available for single-URL balanced validation")
            return findings

        # ==========================================
        # WAF Detection from PassiveStage
        # ==========================================

        detected_waf = getattr(profile, "detected_waf", None)

        if detected_waf:
            log_info(f"[WAF] Adaptive bypass enabled for: {detected_waf}")

        # ==========================================
        # JavaScript Secret Discovery
        # ==========================================

        try:

            secrets = JSSecretExtractor.extract(baseline_body)

            if secrets:

                log_info(f"[Passive] Secrets discovered: {len(secrets)}")

                # ActiveStage must not emit baseline discovery as a validated finding.
                # Preserve the signal as scan metadata for later passive/enrichment use.
                try:
                    if not hasattr(profile, "passive_secrets"):
                        profile.passive_secrets = []

                    for secret in secrets:
                        profile.passive_secrets.append({
                            "type": secret.get("type"),
                            "url": target
                        })
                except Exception:
                    pass

        except Exception:
            pass

        # ================================
        # PHASE 0 — PATH INJECTION
        # ================================

        if self.mode != "quick" and not reduced_api_scan and not time_budget_reached():

            try:

                parsed_path = urlparse(target)
                base_path = parsed_path.path.rstrip("/")

                if not base_path:
                    base_path = "/"

                # Skip meaningless root-only path injection on homepage scans.
                # Keep normal logic for real application paths.
                if base_path not in ("", "/"):

                    path_payloads = [
                        "'",
                        "%27",
                        "../",
                        "..%2f",
                        "../../etc/passwd",
                        ";curl http://test.loopteck.com",
                    ]

                    for payload in path_payloads:

                        injected_path = base_path + payload

                        injected_url = parsed_path._replace(path=injected_path).geturl()

                        resp = safe_get(injected_url)
                        if resp is None:
                            continue

                        body = resp.get("body", "")
                        status = resp.get("status_code", 0)
                        lower_body = body.lower()
                        lower_baseline = baseline_body.lower()

                        file_disclosure = any(
                            indicator.lower() in lower_body
                            for indicator in LFI_INDICATORS
                        )

                        path_error_markers = [
                            "no such file or directory",
                            "failed to open stream",
                            "not found in include_path",
                            "warning: include",
                            "warning: require",
                            "system cannot find the path specified",
                            "the filename, directory name, or volume label syntax is incorrect",
                            "could not open file",
                            "permission denied"
                        ]

                        path_error_signal = any(
                            marker in lower_body
                            for marker in path_error_markers
                        )
                        baseline_has_path_error = any(
                            marker in lower_baseline
                            for marker in path_error_markers
                        )

                        if file_disclosure or (
                            path_error_signal
                            and not baseline_has_path_error
                            and (status != baseline_status or lower_body != lower_baseline)
                        ):

                            evidence = None

                            if file_disclosure:
                                for indicator in LFI_INDICATORS:
                                    if indicator.lower() in lower_body:
                                        evidence = f"file disclosure indicator: {indicator}"
                                        break
                            else:
                                for marker in path_error_markers:
                                    if marker in lower_body:
                                        evidence = f"path handling error: {marker}"
                                        break

                            base = get_base_score("high")
                            conf = 0.8
                            risk = calculate_risk(base, conf)

                            findings.append(validate_finding(Finding(
                                vuln_type="path_injection",
                                severity="high",
                                parameter="URL_PATH",
                                url=injected_url,
                                confidence=conf,
                                risk_score=risk,
                                payload=payload,
                                evidence=evidence
                            )))

            except Exception:
                pass


        # ==========================================
        # OPEN REDIRECT VALIDATION
        # ==========================================

        redirect_signal_names = (
            "redirect",
            "return",
            "return_to",
            "return_url",
            "next",
            "callback",
            "continue",
            "url"
        )
        redirect_relevant = (
            any(
                any(keyword in str(param_name).lower() for keyword in redirect_signal_names)
                for param_name in base_params.keys()
            )
            or any(keyword in parsed.path.lower() for keyword in redirect_signal_names)
        )

        if self.mode != "quick" and not time_budget_reached() and (not reduced_api_scan or redirect_relevant):

            try:
                redirect_engine = active_request_engine.clone()
                redirect_engine.timeout = min(getattr(active_request_engine, "timeout", 10), 5)
                redirect_engine.retries = 0

                redirect_module = OpenRedirectModule(redirect_engine)
                redirect_findings = redirect_module.detect(target) or []

                try:
                    client_side_signals = getattr(redirect_module, "client_side_signals", [])
                    if client_side_signals:
                        if not hasattr(profile, "open_redirect_client_signals"):
                            profile.open_redirect_client_signals = []
                        profile.open_redirect_client_signals.extend(client_side_signals)
                except Exception:
                    pass

                for finding in redirect_findings:
                    if finding and finding.fingerprint not in seen_fingerprints:
                        seen_fingerprints.add(finding.fingerprint)
                        findings.append(finding)

            except Exception as e:
                log_info(f"[Active] Open redirect validation failed: {e}")

        # ==========================================
        # JSON API DISCOVERY
        # ==========================================

        content_type = normalize_content_type(
            baseline_response.get("headers", {}).get("Content-Type", "")
        )
        is_json_content_type = (
            content_type == "application/json"
            or content_type.endswith("+json")
        )

        json_payload = None
        json_mutation_targets = []
        json_api_surface_signals = []
        seen_json_api_surfaces = set()
        content_type_surface_signals = []
        seen_content_type_surfaces = set()

        def record_content_type_surface(surface_type, url, **extra):
            if not url:
                return

            key = (
                surface_type,
                url,
                extra.get("method"),
                extra.get("content_type"),
                extra.get("strategy")
            )

            if key in seen_content_type_surfaces:
                return

            seen_content_type_surfaces.add(key)

            signal = {
                "surface_type": surface_type,
                "url": url
            }
            signal.update(extra)
            content_type_surface_signals.append(signal)

        if is_json_content_type:
            log_info("[ContentType] JSON detected")

            try:
                json_payload = json.loads(baseline_body)
            except Exception:
                json_payload = None

            if json_payload is not None:
                log_info("[ContentType] Mutation strategy: structured-json-key-mutation")
            else:
                log_info("[ContentType] Mutation strategy: metadata-only-json-parse-skip")

        def record_json_api_surface(source, url, **extra):
            if not url:
                return

            key = (
                source,
                url,
                extra.get("method"),
                extra.get("reason")
            )

            if key in seen_json_api_surfaces:
                return

            seen_json_api_surfaces.add(key)

            signal = {
                "source": source,
                "url": url
            }
            signal.update(extra)
            json_api_surface_signals.append(signal)

        if json_payload is not None:
            json_mutation_targets = list(iter_json_mutation_targets(json_payload))
            record_json_api_surface(
                "json_response",
                target,
                content_type=content_type,
                mutation_targets=len(json_mutation_targets)
            )
            record_content_type_surface(
                "json",
                target,
                content_type=content_type,
                strategy="structured-json-key-mutation",
                mutation_targets=len(json_mutation_targets)
            )
        elif is_json_content_type:
            record_content_type_surface(
                "json",
                target,
                content_type=content_type,
                strategy="metadata-only-json-parse-skip"
            )

        try:
            endpoint_cache = list(getattr(PassiveStage, "_endpoint_cache", set()) or [])
        except Exception:
            endpoint_cache = []

        base_netloc = urlparse(target).netloc.lower()

        for endpoint in endpoint_cache:
            parsed_endpoint = urlparse(endpoint)
            endpoint_netloc = parsed_endpoint.netloc.lower()
            endpoint_path = parsed_endpoint.path.lower()

            if endpoint_netloc and endpoint_netloc != base_netloc:
                continue

            if (
                endpoint_path.endswith(".json")
                or endpoint_path == "/api"
                or endpoint_path.startswith("/api/")
                or "/api/" in endpoint_path
            ):
                record_json_api_surface(
                    "js_endpoint",
                    endpoint,
                    reason="js_endpoint_hint"
                )

        # ==========================================
        # FORM DISCOVERY
        # ==========================================

        forms = baseline_forms
        form_content_type_counts = {
            "form": 0,
            "multipart": 0,
            "unsupported": 0
        }

        if self.mode != "quick" and not time_budget_reached():

            if forms:
                log_info(f"[Active] Forms discovered: {len(forms)}")

            for form in forms:
                action_url = form.get("action")
                method = (form.get("method") or "get").lower()
                action_path = urlparse(action_url).path.lower()
                form_content_type = classify_form_content_type(form)
                mutation_strategy = get_form_mutation_strategy(form)

                form_content_type_counts[form_content_type] += 1

                record_content_type_surface(
                    "form",
                    action_url,
                    method=method,
                    content_type=form.get("content_type") or form.get("enctype"),
                    strategy=mutation_strategy,
                    has_file_input=bool(form.get("has_file_input"))
                )

                if (
                    action_path.endswith(".json")
                    or action_path == "/api"
                    or action_path.startswith("/api/")
                    or "/api/" in action_path
                ):
                    record_json_api_surface(
                        "form_action",
                        action_url,
                        method=method,
                        reason="form_action_hint"
                    )

            if form_content_type_counts["form"]:
                log_info(f"[ContentType] Form detected: {form_content_type_counts['form']}")
                log_info("[ContentType] Mutation strategy: form-parameter-mutation")

            if form_content_type_counts["multipart"]:
                log_info(f"[ContentType] Multipart detected: {form_content_type_counts['multipart']}")
                log_info("[ContentType] Mutation strategy: metadata-only-multipart-skip")

            if form_content_type_counts["unsupported"]:
                log_info(
                    f"[ContentType] Unsupported form encoding detected: "
                    f"{form_content_type_counts['unsupported']}"
                )
                log_info("[ContentType] Mutation strategy: skip-unsupported-form-encoding")

        has_body_parameter_surface = bool(
            json_mutation_targets
            or any(form.get("params") for form in forms)
        )

        if self.mode == "balanced" and not params and not has_body_parameter_surface:
            log_info("[Active] Skipped heavy checks (no parameters)")
            return findings

        # ==========================================
        # JSON API INJECTION
        # ==========================================

        if self.mode != "quick" and json_mutation_targets and not time_budget_reached():

            baseline_json_body = baseline_body

            if self.mode == "balanced":
                json_target_limit = 3 if reduced_api_scan else 6
            else:
                json_target_limit = 10

            selected_json_targets = json_mutation_targets[:json_target_limit]

            for path_tokens in selected_json_targets:
                path_label = format_json_path(path_tokens)

                try:
                    test_payload = clone_json_with_mutation(json_payload, path_tokens, "'")
                except Exception:
                    continue

                response = safe_post(
                    target,
                    json=test_payload,
                    headers={"Content-Type": "application/json"}
                )

                if not response:
                    continue

                body = response.get("body", "").lower()
                status = response.get("status_code")
                matched_keyword, rejection_reason = classify_sql_error_signal(
                    baseline_json_body,
                    body,
                    baseline_status,
                    status
                )

                if matched_keyword:

                    findings.append(validate_finding(Finding(
                        vuln_type="json_sql_injection",
                        severity="critical",
                        parameter=path_label,
                        url=target,
                        confidence=0.9,
                        risk_score=calculate_risk(
                            get_base_score("sql injection"),
                            0.9
                        ),
                        payload="'",
                        evidence=f"sql error marker: {matched_keyword}"
                    )))

                    log_sqli_validation(
                        "JSON error",
                        f"path={path_label}",
                        "confirmed",
                        f"marker={matched_keyword}"
                    )
                elif rejection_reason != "no_new_db_marker":
                    log_sqli_validation(
                        "JSON error",
                        f"path={path_label}",
                        "rejected",
                        rejection_reason
                    )

        selected_count = 0

        if self.mode != "quick" and json_mutation_targets:
            if self.mode == "balanced":
                selected_count = min(len(json_mutation_targets), 3 if reduced_api_scan else 6)
            else:
                selected_count = min(len(json_mutation_targets), 10)

        log_info(
            f"[Active] JSON/API surfaces discovered: {len(json_api_surface_signals)} | "
            f"mutation targets: {len(json_mutation_targets)} | "
            f"selected: {selected_count}"
        )

        if json_api_surface_signals:
            try:
                if not hasattr(profile, "json_api_surface_signals"):
                    profile.json_api_surface_signals = []

                profile.json_api_surface_signals.extend(json_api_surface_signals)
            except Exception:
                pass

        if content_type_surface_signals:
            try:
                if not hasattr(profile, "content_type_surface_signals"):
                    profile.content_type_surface_signals = []

                profile.content_type_surface_signals.extend(content_type_surface_signals)
            except Exception:
                pass

        # ------------------------------------------------
        # PARAMETER AVAILABILITY GUARD
        # ------------------------------------------------
        if not params:
            log_info("[Active] No parameters available for injection testing")
            return findings

        # ==========================================
        # Parameter Risk Ranking
        # ==========================================

        try:
            ranked_param_names, priority_counts = rank_param_names(
                list(params.keys()),
                source="url/query",
                context=parsed.path
            )

            if ranked_param_names:
                ranked_params = {}
                for name in ranked_param_names:
                    if name in params and name not in ranked_params:
                        ranked_params[name] = params[name]

                if len(ranked_params) == len(params):
                    params = ranked_params
                    log_info(
                        f"[ParamWeighting] Ranked {len(ranked_param_names)} parameters | "
                        f"high={priority_counts['high']} medium={priority_counts['medium']} "
                        f"low={priority_counts['low']}"
                    )
                else:
                    raise ValueError("ranked parameter mapping mismatch")
            else:
                params = ParamRiskRanker.rank(params)

        except Exception:
            try:
                params = ParamRiskRanker.rank(params)
            except Exception:
                pass

        # ==========================================
        # COOKIE DISCOVERY
        # ==========================================

        cookies = baseline_response.get("set_cookie", [])

        if cookies:
            log_info(f"[Active] Cookies discovered: {len(cookies)}")

        # ==========================================
        # COOKIE INJECTION TESTING
        # ==========================================

        if self.mode != "quick" and not reduced_api_scan and not time_budget_reached():

            for raw_cookie in cookies:
                if time_budget_reached():
                    break

                try:
                    cookie_name = raw_cookie.split("=")[0]
                except Exception:
                    continue

                payload = "XSSCOOKIE"

                try:
                    cookie_engine = active_request_engine.clone()
                    cookie_engine.timeout = min(getattr(active_request_engine, "timeout", 10), 4)
                    cookie_engine.retries = 0

                    cookie_engine.set_cookie(
                        cookie_name,
                        payload,
                        domain=urlparse(target).hostname
                    )

                    response = cookie_engine.get(target, use_cache=False)

                except Exception:
                    continue

                if not response or response.get("error"):
                    continue

                body = response.get("body", "")

                if payload in body:

                    log_info(f"[Active] Cookie reflection observed: {cookie_name}")

                    # Reflection alone is not a validated exploit finding.
                    # Preserve it as metadata instead of emitting a final result.
                    try:
                        if not hasattr(profile, "cookie_reflections"):
                            profile.cookie_reflections = []

                        profile.cookie_reflections.append({
                            "parameter": cookie_name,
                            "url": target
                        })
                    except Exception:
                        pass

        # ==========================================
        # POST FORM TESTING
        # ==========================================

        if self.mode != "quick" and not time_budget_reached():

            for form in forms:
                if time_budget_reached():
                    break

                if form["method"] != "post":
                    continue

                action = form["action"]
                form_params = form["params"]

                if not form_params:
                    continue

                ranked_form_params, _ = rank_param_names(
                    form_params,
                    source="form",
                    context=action
                )
                if ranked_form_params:
                    form_params = ranked_form_params

                base_request_kwargs = build_form_request_kwargs(form, {p: "1" for p in form_params})

                if not base_request_kwargs:
                    continue

                log_info(f"[Active] Testing POST form: {action}")

                base_data = dict(base_request_kwargs["data"])
                baseline_form_response = safe_post(action, **base_request_kwargs)
                baseline_form_body = ""
                baseline_form_status = None

                if baseline_form_response:
                    baseline_form_body = baseline_form_response.get("body", "")
                    baseline_form_status = baseline_form_response.get("status_code")

                for param in form_params:
                    if time_budget_reached():
                        break

                    test_data = base_data.copy()
                    test_data[param] = "'"

                    test_request_kwargs = build_form_request_kwargs(form, test_data)

                    if not test_request_kwargs:
                        continue

                    response = safe_post(action, **test_request_kwargs)

                    if not response:
                        continue

                    body = response.get("body", "")
                    status = response.get("status_code")
                    matched_keyword, rejection_reason = classify_sql_error_signal(
                        baseline_form_body,
                        body,
                        baseline_form_status,
                        status
                    )

                    if matched_keyword:

                        findings.append(validate_finding(Finding(
                            vuln_type="sql_injection_post",
                            severity="critical",
                            parameter=param,
                            url=action,
                            confidence=0.9,
                            risk_score=calculate_risk(
                                get_base_score("sql injection"),
                                0.9
                            ),
                            payload="'",
                            evidence=f"sql error marker: {matched_keyword}"
                        )))

                        log_sqli_validation(
                            "Form error",
                            f"form={action} param={param}",
                            "confirmed",
                            f"marker={matched_keyword}"
                        )
                    elif rejection_reason != "no_new_db_marker":
                        log_sqli_validation(
                            "Form error",
                            f"form={action} param={param}",
                            "rejected",
                            rejection_reason
                        )

        # ==========================================
        # HEADER FUZZING
        # ==========================================

        if self.mode != "quick" and not reduced_api_scan and not time_budget_reached():

            header_payloads = {
                "X-Forwarded-Host": "evil.com",
                "X-Original-URL": "/admin",
                "X-Rewrite-URL": "/admin",
                "X-Host": "evil.com",
                "X-Forwarded-For": "127.0.0.1"
            }

            for header, payload in header_payloads.items():
                if time_budget_reached():
                    break

                try:

                    header_engine = active_request_engine.clone()
                    header_engine.timeout = min(getattr(active_request_engine, "timeout", 10), 4)
                    header_engine.retries = 0

                    header_engine.update_headers({
                        header: payload
                    })

                    response = header_engine.get(target, use_cache=False)

                    if not response or response.get("error"):
                        continue

                    body = response.get("body", "")
                    status = response.get("status_code", 0)
                    headers_resp = response.get("headers", {})

                    length_diff = abs(len(body) - len(baseline_body))
                    status_changed = status != baseline_status
                    major_length_change = length_diff > max(120, int(len(baseline_body) * 0.15))

                    location_header = ""
                    for hk, hv in headers_resp.items():
                        if str(hk).lower() == "location":
                            location_header = str(hv)
                            break

                    reflected_host_signal = (
                        "evil.com" in body.lower()
                        or "evil.com" in str(headers_resp).lower()
                    )

                    strong_header_signal = (
                        status_changed
                        or bool(location_header)
                        or reflected_host_signal
                    )

                    if strong_header_signal and (status_changed or major_length_change or reflected_host_signal):

                        log_info(f"[Active] Header behavior change observed: {header}")

                        # Response-difference signals are useful, but they are not
                        # validated exploit findings. Preserve them as metadata only.
                        try:
                            if not hasattr(profile, "header_behavior_signals"):
                                profile.header_behavior_signals = []

                            profile.header_behavior_signals.append({
                                "parameter": header,
                                "url": target,
                                "status_changed": status_changed,
                                "major_length_change": major_length_change,
                                "location_header": location_header,
                                "reflected_host_signal": reflected_host_signal
                            })
                        except Exception:
                            pass

                except Exception:
                    pass


        # ----------------------------------------------------------
        # Adaptive response-speed profiling (additive, safe)
        # ----------------------------------------------------------
        adaptive = profile

        # ==========================================
        # SSRF & RCE Professional Modules
        # ==========================================

        if self.mode == "quick":
            if should_run_ssrf:
                log_info("[SSRF] Skipped: quick mode")
            if should_run_rce:
                log_info("[RCE] Skipped: quick mode")
        elif time_budget_reached():
            if should_run_ssrf:
                log_info("[SSRF] Skipped: active time budget reached before SSRF validation")
            if should_run_rce:
                log_info("[RCE] Skipped: active time budget reached before RCE validation")
        else:
            ssrf_surface_signals = []

            for form in forms:
                candidate_form_params = [
                    form_param for form_param in (form.get("params") or [])
                    if is_ssrf_candidate_param(form_param)
                ]

                if not candidate_form_params:
                    continue

                ssrf_surface_signals.append({
                    "source": "form",
                    "method": form.get("method") or "",
                    "url": form.get("action") or "",
                    "params": candidate_form_params
                })

            if json_mutation_targets:
                json_ssrf_candidates = []

                for path_tokens in json_mutation_targets:
                    path_label = format_json_path(path_tokens)

                    try:
                        path_value = get_json_path_value(json_payload, path_tokens)
                    except Exception:
                        continue

                    if is_ssrf_candidate_param(path_label, [path_value]):
                        json_ssrf_candidates.append(path_label)

                if json_ssrf_candidates:
                    ssrf_surface_signals.append({
                        "source": "json",
                        "url": target,
                        "params": list(dict.fromkeys(json_ssrf_candidates))
                    })

            if ssrf_surface_signals:
                log_info(f"[Active] SSRF surface signals discovered: {len(ssrf_surface_signals)}")

                try:
                    if not hasattr(profile, "ssrf_surface_signals"):
                        profile.ssrf_surface_signals = []

                    profile.ssrf_surface_signals.extend(ssrf_surface_signals)
                except Exception:
                    pass

            def run_ssrf_detection(ssrf_target, candidate_params):
                ssrf_detector = SSRFDetector(
                    active_request_engine,
                    aggressive=self.aggressive_ssrf
                )
                findings.extend(ssrf_detector.detect(
                    ssrf_target,
                    candidate_params=candidate_params
                ))

                try:
                    internal_service_signals = getattr(ssrf_detector, "internal_service_signals", [])
                    if internal_service_signals:
                        if not hasattr(profile, "ssrf_internal_service_signals"):
                            profile.ssrf_internal_service_signals = []
                        profile.ssrf_internal_service_signals.extend(internal_service_signals)
                except Exception:
                    pass

            if should_run_ssrf:
                if ssrf_query_candidates:
                    log_info(f"[Active] SSRF query candidates: {ssrf_query_candidates}")
                    run_ssrf_detection(target, ssrf_query_candidates)

                if get_form_ssrf_targets:
                    form_target_limit = 2 if self.mode == "balanced" else 4
                    trimmed_form_targets = get_form_ssrf_targets[:form_target_limit]

                    log_info(f"[Active] SSRF GET form candidates: {len(trimmed_form_targets)}")

                    for candidate_param, ssrf_form_url in trimmed_form_targets:
                        if time_budget_reached():
                            break
                        run_ssrf_detection(ssrf_form_url, [candidate_param])
            else:
                log_info("[Active] Skipping SSRF module: no strictly testable SSRF-like inputs")

            if should_run_rce:
                rce_detector = RCEDetector(active_request_engine)
                findings.extend(rce_detector.detect(target))
            else:
                log_info("[Active] Skipping RCE module: no RCE-like parameters")


        # ================================
        # PHASE E — OS AUTO DETECTION (ADDITIVE)
        # ================================
        if not self.detected_os:
            try:
                os_result = OSDetector.detect(
                    response_headers=baseline_headers,
                    response_body=baseline_body
                )
                self.detected_os = os_result.os_type
            except Exception:
                self.detected_os = "unknown"

        # fingerprint = BodyFingerprint(baseline_body)

        # ==========================================================
        # JWT DETECTION
        # ==========================================================

        if self.mode in ["balanced", "deep"] and not time_budget_reached():

            auth_header = active_request_engine.session.headers.get("Authorization")

            if auth_header and "Bearer " in auth_header:

                token = auth_header.split("Bearer ")[1]
                parts = token.split(".")

                if len(parts) == 3:
                    try:
                        header = json.loads(decode_base64(parts[0]).decode())
                        alg = header.get("alg", "").lower()

                        if alg == "none":

                            log_info("[Active] JWT alg=none token observed")

                            # Header-only observation is not a validated exploit finding.
                            # Preserve it as metadata; keep forged-token bypass validation below.
                            try:
                                if not hasattr(profile, "jwt_signals"):
                                    profile.jwt_signals = []

                                profile.jwt_signals.append({
                                    "type": "jwt_none_algorithm",
                                    "parameter": "Authorization",
                                    "url": target
                                })
                            except Exception:
                                pass

                        forged_header = {"alg": "none", "typ": "JWT"}
                        encoded_header = base64.urlsafe_b64encode(
                            json.dumps(forged_header).encode()
                        ).decode().rstrip("=")

                        forged_token = f"{encoded_header}.{parts[1]}."

                        original_auth = auth_header

                        try:
                            normalized_baseline_body = normalize_body(baseline_body)

                            unauth_response = None

                            try:
                                active_request_engine.session.headers.pop("Authorization", None)
                                unauth_response = safe_get(target)
                            finally:
                                active_request_engine.update_headers({
                                    "Authorization": original_auth
                                })

                            active_request_engine.update_headers({
                                "Authorization": f"Bearer {forged_token}"
                            })

                            test_response = safe_get(target)

                            unauth_differs_from_baseline = False
                            forged_matches_baseline = False

                            if unauth_response:
                                unauth_differs_from_baseline = (
                                    unauth_response.get("status_code") != baseline_status
                                    or ResponseCluster.is_significantly_different(
                                        ClusterFP(
                                            baseline_status,
                                            normalized_baseline_body
                                        ),
                                        ClusterFP(
                                            unauth_response.get("status_code"),
                                            normalize_body(unauth_response.get("body", ""))
                                        )
                                    )
                                )

                            if test_response:
                                forged_matches_baseline = (
                                    test_response.get("status_code") == baseline_status
                                    and not ResponseCluster.is_significantly_different(
                                        ClusterFP(
                                            baseline_status,
                                            normalized_baseline_body
                                        ),
                                        ClusterFP(
                                            test_response.get("status_code"),
                                            normalize_body(test_response.get("body", ""))
                                        )
                                    )
                                )

                            if unauth_differs_from_baseline and forged_matches_baseline:

                                base = get_base_score("high")
                                conf = 0.95
                                risk = calculate_risk(base, conf)

                                finding = validate_finding(Finding(
                                    vuln_type="jwt_alg_none_bypass",
                                    severity="high",
                                    parameter="Authorization",
                                    url=target,
                                    confidence=conf,
                                    risk_score=risk
                                ))

                                if finding is not None and finding.fingerprint not in seen_fingerprints:
                                    seen_fingerprints.add(finding.fingerprint)
                                    findings.append(finding)

                        finally:
                            try:
                                active_request_engine.update_headers({
                                    "Authorization": original_auth
                                })
                            except Exception:
                                pass


                    except Exception:
                        pass

        # ==========================================================
        # PARAMETER TESTING
        # ==========================================================

        def process_param(param):

            local_findings = []
            normalized_baseline_body = normalize_body(baseline_body)

            if time_budget_reached():
                return

            log_info(f"[Active] Testing parameter: {param}")

            # ======================================================
            # PATH TRAVERSAL
            # ======================================================

            if self.mode != "quick" and ("file" in param.lower() or "path" in param.lower()):

                if self.mode == "quick":
                    max_depth = 3
                elif self.mode == "balanced":
                    max_depth = 5
                else:
                    max_depth = 8

                target_files = ["etc/passwd", "windows/win.ini"]
                found_traversal = False

                for depth in range(1, max_depth + 1):

                    traversal = "../" * depth

                    for target_file in target_files:

                        payloads = [
                            traversal + target_file,
                            traversal.replace("/", "%2f") + target_file,
                            traversal.replace("/", "\\") + target_file,
                            traversal + target_file + "%00"
                        ]

                        for payload in payloads:

                            test_params = build_params(base_params, param, payload)

                            test_url = urlunparse(parsed._replace(
                                query=urlencode(test_params, doseq=True)
                            ))

                            # ==============================
                            # UPDATED: Guarded request
                            # ==============================
                            response = safe_get(test_url)
                            if response is None:
                                continue

                            body = response.get("body", "")
                            lower_body = body.lower()
                            lower_baseline = normalized_baseline_body.lower()

                            matched_indicator = None
                            for ind in LFI_INDICATORS:
                                if ind.lower() in lower_body and ind.lower() not in lower_baseline:
                                    matched_indicator = ind
                                    break

                            if matched_indicator:

                                base = get_base_score("high")
                                conf = 0.99
                                risk = calculate_risk(base, conf)

                                local_findings.append(validate_finding(Finding(
                                    vuln_type="path_traversal",
                                    severity="high",
                                    parameter=param,
                                    url=test_url,
                                    confidence=conf,
                                    risk_score=risk,
                                    payload=payload,
                                    evidence=f"file disclosure indicator: {matched_indicator}"
                                )))
                                found_traversal = True
                                break

                        if found_traversal:
                            break

                    if found_traversal:
                        break

            log_info("[Active] Running SQL injection tests")

            # ======================================================
            # SQL ERROR-BASED (B2 HARDENED - DIFFERENTIAL VALIDATION)
            # ======================================================

            error_payload = "'"
            effective_error_payload = error_payload

            if detected_waf:
                error_payload = WAFBypassEngine.mutate(error_payload, detected_waf)
                effective_error_payload = error_payload

            test_params = build_params(base_params, param, error_payload)

            test_url = urlunparse(parsed._replace(
                query=urlencode(test_params, doseq=True)
            ))

            response = safe_get(test_url)

            if response is not None:

                # Phase E: SQL evasion retry if blocked
                if response.get("status_code") == 403:
                    mutated_payload = SQLEvasionEngine.mutate(error_payload, "inline_comment")
                    retry_params = build_params(base_params, param, mutated_payload)
                    retry_url = urlunparse(parsed._replace(
                        query=urlencode(retry_params, doseq=True)
                    ))

                    retry_response = safe_get(retry_url)
                    if retry_response is not None:
                        response = retry_response
                        test_url = retry_url
                        effective_error_payload = mutated_payload

                baseline_lower = baseline_body
                response_lower = response.get("body", "")
                response_status = response.get("status_code")
                matched_keyword, rejection_reason = classify_sql_error_signal(
                    baseline_lower,
                    response_lower,
                    baseline_status,
                    response_status
                )

                if matched_keyword:

                    base = get_base_score("sql injection")
                    conf = 0.9
                    risk = calculate_risk(base, conf)

                    local_findings.append(validate_finding(Finding(
                        vuln_type="sql_injection_error",
                        severity="critical",
                        parameter=param,
                        url=test_url,
                        confidence=conf,
                        risk_score=risk,
                        payload=effective_error_payload,
                        evidence=f"sql error marker: {matched_keyword}"
                    )))
                    log_sqli_validation(
                        "Query error",
                        f"param={param}",
                        "confirmed",
                        f"marker={matched_keyword}"
                    )
                else:
                    log_sqli_validation(
                        "Query error",
                        f"param={param}",
                        "rejected",
                        rejection_reason
                    )

            # ======================================================
            # SQL BOOLEAN-BASED (B1 HARDENED - CONFIRMATION LOGIC)
            # ======================================================

            if self.mode in ["balanced", "deep"]:

                log_info("[Active] Running SQL boolean tests")

                true_payload = "1 AND 1=1"
                false_payload = "1 AND 1=2"

                if detected_waf:
                    true_payload = WAFBypassEngine.mutate(true_payload, detected_waf)
                    false_payload = WAFBypassEngine.mutate(false_payload, detected_waf)

                true_params = build_params(base_params, param, true_payload)
                false_params = build_params(base_params, param, false_payload)

                true_url = urlunparse(parsed._replace(
                    query=urlencode(true_params, doseq=True)
                ))

                false_url = urlunparse(parsed._replace(
                    query=urlencode(false_params, doseq=True)
                ))

                resp_true = safe_get(true_url)
                resp_false = safe_get(false_url)

                if resp_true is not None and resp_false is not None:

                    body_true = normalize_body(resp_true.get("body", ""))
                    body_false = normalize_body(resp_false.get("body", ""))
                    normalized_baseline_body = normalize_body(baseline_body)

                    diff_engine = AdaptiveResponseDiff(
                        baseline_status,
                        normalized_baseline_body
                    )

                    true_diff = diff_engine.compare(
                        resp_true.get("status_code"),
                        body_true
                    )

                    false_diff = diff_engine.compare(
                        resp_false.get("status_code"),
                        body_false
                    )
                    false_error_marker, false_error_reason = classify_sql_error_signal(
                        normalized_baseline_body,
                        body_false,
                        baseline_status,
                        resp_false.get("status_code")
                    )
                    true_stable = (
                        resp_true.get("status_code") == baseline_status
                        and not true_diff["significant"]
                    )
                    false_stable = resp_false.get("status_code") == baseline_status
                    true_false_clustered = ResponseCluster.is_significantly_different(
                        ClusterFP(resp_true.get("status_code"), body_true),
                        ClusterFP(resp_false.get("status_code"), body_false)
                    )

                    if (
                        true_stable
                        and false_stable
                        and false_diff["significant"]
                        and not false_error_marker
                        and false_error_reason not in ("generic_sql_text_only", "unstable_server_error")
                        and true_false_clustered
                    ):

                        base = get_base_score("sql injection")
                        conf = 0.9 + (false_diff["score"] * 0.1)
                        risk = calculate_risk(base, conf)

                        local_findings.append(validate_finding(Finding(
                            vuln_type="sql_injection_boolean",
                            severity="critical",
                            parameter=param,
                            url=true_url,
                            confidence=conf,
                            risk_score=risk,
                            payload=f"true={true_payload} | false={false_payload}",
                            evidence=(
                                f"true branch matched baseline while false branch diverged "
                                f"(true_score={true_diff['score']:.2f}, false_score={false_diff['score']:.2f}, "
                                f"status={baseline_status}/{resp_false.get('status_code')})"
                            )
                        )))
                        log_sqli_validation(
                            "Boolean",
                            f"param={param}",
                            "confirmed",
                            (
                                f"true_score={true_diff['score']:.2f} "
                                f"false_score={false_diff['score']:.2f}"
                            )
                        )

                        try:
                            base_fp = ClusterFP(baseline_status, normalized_baseline_body)
                            true_fp = ClusterFP(resp_true.get("status_code"), body_true)
                            false_fp = ClusterFP(resp_false.get("status_code"), body_false)

                            if (
                                adaptive.allow_boolean_cluster()
                                and not ResponseCluster.is_significantly_different(base_fp, true_fp)
                                and ResponseCluster.is_significantly_different(base_fp, false_fp)
                                and ResponseCluster.is_significantly_different(true_fp, false_fp)
                            ):
                                log_info(f"[SQLi] Boolean cluster signal observed for param={param}")

                                # Cluster heuristics are supportive evidence, not an
                                # independently validated exploit finding.
                                try:
                                    if not hasattr(profile, "boolean_cluster_signals"):
                                        profile.boolean_cluster_signals = []

                                    profile.boolean_cluster_signals.append({
                                        "parameter": param,
                                        "url": true_url,
                                        "type": "sql_injection_boolean_clustered"
                                    })
                                except Exception:
                                    pass
                        except Exception:
                            pass
                    else:
                        if not true_stable:
                            reason = "true_branch_diverged_from_baseline"
                        elif not false_stable:
                            reason = "false_branch_changed_status"
                        elif false_error_marker or false_error_reason == "generic_sql_text_only":
                            reason = "false_branch_produced_error_like_response"
                        elif not false_diff["significant"]:
                            reason = "false_branch_not_significant"
                        elif not true_false_clustered:
                            reason = "true_false_responses_too_similar"
                        else:
                            reason = false_error_reason or "insufficient_boolean_differential"

                        log_sqli_validation(
                            "Boolean",
                            f"param={param}",
                            "rejected",
                            reason
                        )


            # ======================================================
            # SQL TIME-BASED (HARDENED WITH JITTER CONTROL)
            # ======================================================

            if self.mode == "deep" and param in ["id", "user_id", "uid", "account_id"]:

                delay_payload = "' OR SLEEP(5)--"

                if detected_waf:
                    delay_payload = WAFBypassEngine.mutate(delay_payload, detected_waf)

                def measure_response_time(url, attempts=3):

                    times = []

                    for _ in range(attempts):

                        if not budget.allow():
                            return times

                        start = time.perf_counter()

                        response = active_request_engine.get(url, use_cache=False)

                        end = time.perf_counter()

                        if response is None:
                            continue

                        duration = end - start

                        log_info(f"[Timing] {duration:.3f}s")

                        times.append(duration)

                    return times

                # 🔹 Measure baseline
                baseline_params = isolate_params(params, param, params[param])
                baseline_url = urlunparse(parsed._replace(
                    query=urlencode(baseline_params, doseq=True)
                ))

                baseline_times = measure_response_time(baseline_url)

                # Ensure enough samples
                if len(baseline_times) < 3:
                    log_sqli_validation("Time", f"param={param}", "rejected", "insufficient_baseline_samples")
                    return

                baseline_times = sorted(baseline_times)

                # Trim outliers only if safe
                if len(baseline_times) > 4:
                    baseline_times = baseline_times[1:-1]

                # Prevent empty list crash
                if not baseline_times:
                    log_sqli_validation("Time", f"param={param}", "rejected", "empty_baseline_after_trim")
                    return

                baseline_max = max(baseline_times)

                # 🔹 Measure delay
                delay_params = isolate_params(params, param, delay_payload)

                delay_url = urlunparse(parsed._replace(
                    query=urlencode(delay_params, doseq=True)
                ))

                delay_times = measure_response_time(delay_url)

                if len(delay_times) < 3:
                    log_sqli_validation("Time", f"param={param}", "rejected", "insufficient_delay_samples")
                    return

                # Detect strongest delay instead of median (more reliable)

                delay_max = max(delay_times)
                baseline_max = max(baseline_times)

                delay_difference = delay_max - baseline_max

                if delay_difference > TIME_DELAY_THRESHOLD and delay_max > 4:

                    # Confirmation check
                    confirm_times = measure_response_time(delay_url, attempts=3)

                    if len(confirm_times) < 3:
                        log_sqli_validation("Time", f"param={param}", "rejected", "insufficient_confirmation_samples")
                        return

                    confirm_max = max(confirm_times)
                    confirm_diff = confirm_max - baseline_max

                    if confirm_diff <= TIME_DELAY_THRESHOLD:
                        log_sqli_validation("Time", f"param={param}", "rejected", "confirmation_delay_not_reproduced")
                        return

                    stability_response = safe_get(delay_url)

                    if stability_response is None:
                        log_sqli_validation("Time", f"param={param}", "rejected", "missing_stability_response")
                        return

                    stability_body = normalize_body(stability_response.get("body", ""))
                    stability_diff = AdaptiveResponseDiff(
                        baseline_status,
                        normalized_baseline_body
                    ).compare(
                        stability_response.get("status_code"),
                        stability_body
                    )

                    if (
                        stability_response.get("status_code") != baseline_status
                        or stability_diff["significant"]
                    ):
                        log_sqli_validation(
                            "Time",
                            f"param={param}",
                            "rejected",
                            "delayed_response_unstable"
                        )
                        return

                    base = get_base_score("sql injection")
                    conf = 0.98
                    risk = calculate_risk(base, conf)

                    local_findings.append(validate_finding(Finding(
                        vuln_type="sql_injection_time_based",
                        severity="critical",
                        parameter=param,
                        url=delay_url,
                        confidence=conf,
                        risk_score=risk,
                        payload=delay_payload,
                        evidence=(
                            f"repeated delay over baseline "
                            f"(baseline_max={baseline_max:.2f}s, delay_max={delay_max:.2f}s, confirm_max={confirm_max:.2f}s)"
                        )
                    )))
                    log_sqli_validation(
                        "Time",
                        f"param={param}",
                        "confirmed",
                        (
                            f"baseline_max={baseline_max:.2f}s "
                            f"delay_max={delay_max:.2f}s confirm_max={confirm_max:.2f}s"
                        )
                    )
                else:
                    log_sqli_validation(
                        "Time",
                        f"param={param}",
                        "rejected",
                        (
                            f"delay_difference={delay_difference:.2f}s "
                            f"delay_max={delay_max:.2f}s"
                        )
                    )

            # ======================================================
            # IDOR DETECTION
            # ======================================================

            if self.mode != "quick" and not time_budget_reached():

                try:

                    idor_result = IDORDetector.test(
                        target,
                        parsed,
                        dict(base_params),
                        param,
                        active_request_engine
                    )

                    if idor_result:

                        if idor_result.get("type") == "idor":

                            confidence = float(idor_result.get("confidence") or 0.9)
                            finding = validate_finding(Finding(
                                vuln_type="idor",
                                severity="high",
                                parameter=param,
                                url=idor_result.get("url") or target,
                                confidence=confidence,
                                risk_score=calculate_risk(
                                    get_base_score("high"),
                                    confidence
                                ),
                                payload=idor_result.get("payload"),
                                evidence=idor_result.get("evidence")
                            ))

                            if finding.fingerprint not in seen_fingerprints:
                                seen_fingerprints.add(finding.fingerprint)
                                findings.append(finding)

                                log_info(f"[IDOR] Confirmed finding emitted for param={param}")

                        else:
                            log_info(f"[IDOR] Possible signal observed for param={param}")

                            try:
                                if not hasattr(profile, "idor_signals"):
                                    profile.idor_signals = []

                                profile.idor_signals.append({
                                    "parameter": param,
                                    "url": idor_result.get("url"),
                                    "type": idor_result.get("type"),
                                    "payload": idor_result.get("payload"),
                                    "evidence": idor_result.get("evidence")
                                })
                            except Exception:
                                pass

                except Exception:
                    pass

            log_info("[Active] Running XSS tests")

            # ======================================================
            # CONTEXT-AWARE REFLECTED XSS (HARDENED – NO LOGIC REMOVED)
            # ======================================================

            unique_marker = "XSS" + str(int(time.time() * 1000))[-6:]

            probe_params = build_params(base_params, param, unique_marker)

            probe_url = urlunparse(parsed._replace(
                query=urlencode(probe_params, doseq=True)
            ))

            probe_response = safe_get(probe_url)
            if probe_response is None:
                log_info(f"[XSS] Skipping {param}: probe request failed")
                return

            probe_body = probe_response.get("body", "")

            test_body = None
            test_url = None

            if unique_marker not in probe_body:
                log_info(f"[XSS] No reflection detected for param={param}")
            else:
                context, escaped = self.detect_xss_context(probe_body, unique_marker)

                if escaped:
                    log_info(f"[XSS] Reflection escaped for param={param} context={context}")
                else:
                    log_info(f"[XSS] Reflection context for param={param}: {context}")

                    if context == "script":
                        payload_candidates = [
                            f"';{unique_marker}//",
                            f'";{unique_marker}//'
                        ]
                    elif context == "attribute":
                        payload_candidates = [
                            f'"><script>{unique_marker}</script>',
                            f"'><script>{unique_marker}</script>"
                        ]
                    elif context == "html":
                        payload_candidates = [
                            f"<script>{unique_marker}</script>"
                        ]
                    else:
                        payload_candidates = [
                            f'"><script>{unique_marker}</script>'
                        ]

                    xss_valid = False
                    test_body = ""
                    test_url = None
                    last_reason = "all payload candidates failed"
                    xss_waf_retry_executed = 0
                    xss_waf_retry_confirmed = 0
                    xss_waf_retry_reason = "not_needed"
                    validated_payload = None
                    validated_reason = None
                    validated_content_type = ""

                    for xss_payload in payload_candidates:

                        candidate_payload = xss_payload

                        test_params = build_params(base_params, param, candidate_payload)

                        candidate_url = urlunparse(parsed._replace(
                            query=urlencode(test_params, doseq=True)
                        ))

                        test_response = safe_get(candidate_url)
                        if test_response is None:
                            last_reason = "candidate request failed"
                            continue

                        candidate_body = test_response.get("body", "")
                        valid, validation_reason = validate_reflected_xss_payload(
                            context,
                            unique_marker,
                            candidate_payload,
                            candidate_body
                        )

                        if valid and not is_browser_executable_xss_response(test_response):
                            valid = False
                            validation_reason = "payload reflected in non-browser-executable response"

                        if not valid:
                            last_reason = validation_reason or last_reason

                        if valid:
                            xss_valid = True
                            test_body = candidate_body
                            test_url = candidate_url
                            validated_payload = candidate_payload
                            validated_reason = "reflected_payload_executable_context"
                            validated_content_type = normalize_content_type(
                                response_header_value(test_response, "Content-Type")
                            )
                            log_info(f"[XSS] Validation succeeded for param={param} context={context}")
                            break

                        if xss_waf_retry_executed >= 2 or xss_waf_retry_confirmed:
                            continue

                        retry_reason = classify_xss_waf_retry_reason(
                            baseline_status,
                            baseline_body,
                            probe_body,
                            test_response,
                            context,
                            unique_marker,
                            last_reason
                        )

                        if retry_reason:
                            xss_waf_retry_reason = retry_reason
                            log_waf_retry(
                                "XSS retry",
                                f"param={param} context={context}",
                                "considered",
                                retry_reason
                            )

                            for variant_name, retry_payload in build_xss_waf_retry_variants(
                                xss_payload,
                                detected_waf
                            ):
                                if xss_waf_retry_executed >= 2:
                                    break

                                xss_waf_retry_executed += 1
                                log_waf_retry(
                                    "XSS retry",
                                    f"param={param} context={context}",
                                    "executed",
                                    f"variant={variant_name}"
                                )

                                retry_params = build_params(base_params, param, retry_payload)
                                retry_url = urlunparse(parsed._replace(
                                    query=urlencode(retry_params, doseq=True)
                                ))

                                retry_response = safe_get(retry_url)
                                if retry_response is None:
                                    last_reason = "retry request failed"
                                    log_waf_retry(
                                        "XSS retry",
                                        f"param={param} context={context}",
                                        "rejected",
                                        f"variant={variant_name} reason={last_reason}"
                                    )
                                    continue

                                retry_body = retry_response.get("body", "")
                                retry_valid, retry_failure_reason = validate_reflected_xss_payload(
                                    context,
                                    unique_marker,
                                    retry_payload,
                                    retry_body
                                )

                                if retry_valid and not is_browser_executable_xss_response(retry_response):
                                    retry_valid = False
                                    retry_failure_reason = "payload reflected in non-browser-executable response"

                                if retry_valid:
                                    xss_valid = True
                                    xss_waf_retry_confirmed = 1
                                    test_body = retry_body
                                    test_url = retry_url
                                    validated_payload = retry_payload
                                    validated_reason = "reflected_payload_executable_context_waf_retry"
                                    validated_content_type = normalize_content_type(
                                        response_header_value(retry_response, "Content-Type")
                                    )
                                    log_info(
                                        f"[XSS] Validation succeeded for param={param} "
                                        f"context={context} via waf_retry variant={variant_name}"
                                    )
                                    break

                                last_reason = retry_failure_reason or "retry validation failed"
                                log_waf_retry(
                                    "XSS retry",
                                    f"param={param} context={context}",
                                    "rejected",
                                    f"variant={variant_name} reason={last_reason}"
                                )

                        elif xss_waf_retry_reason == "not_needed":
                            xss_waf_retry_reason = "no_filter_signal"

                        if xss_valid:
                            break

                    if not xss_valid and xss_waf_retry_reason == "not_needed":
                        xss_waf_retry_reason = "not_applicable"

                    log_info(
                        f"[WAF] XSS retry summary: param={param} | "
                        f"executed={xss_waf_retry_executed} | "
                        f"confirmed={xss_waf_retry_confirmed} | "
                        f"reason={xss_waf_retry_reason}"
                    )

                    if not xss_valid:
                        log_info(f"[XSS] Validation failed for param={param} context={context}: {last_reason}")

                    if xss_valid:

                        if context == "script":
                            conf = 0.99
                        elif context == "attribute":
                            conf = 0.96
                        elif context == "html":
                            conf = 0.90
                        elif context == "comment":
                            conf = 0.55
                        else:
                            conf = 0.80

                        base = get_base_score("high")
                        risk = calculate_risk(base, conf)
                        evidence = {
                            "validation_status": "validated",
                            "validation_reason": validated_reason or "reflected_payload_executable_context",
                            "reportability": "client_reportable",
                            "context": context,
                            "payload_reflected": True,
                            "content_type": validated_content_type,
                            "marker": unique_marker,
                            "waf_retry_confirmed": bool(xss_waf_retry_confirmed),
                            "waf_retry_reason": xss_waf_retry_reason,
                        }

                        local_findings.append(validate_finding(Finding(
                            vuln_type="xss_reflected",
                            severity="high",
                            parameter=param,
                            url=test_url,
                            confidence=conf,
                            risk_score=risk,
                            payload=validated_payload,
                            evidence=evidence
                        )))

            dom_confirmed = 0
            dom_metadata = 0

            try:
                dom_detector = DOMXSSDetector()
                dom_signals = dom_detector.scan(probe_body)

                if not dom_signals:
                    log_info(f"[DOM] Candidate rejected for param={param}: no_source_sink_signal")
                else:
                    assessed_signals = [
                        (signal, dom_detector.assess_signal(signal, source_mode="query"))
                        for signal in dom_signals
                    ]

                    confirmed_candidates = [
                        (signal, assessment)
                        for signal, assessment in assessed_signals
                        if assessment.get("confirmed")
                    ]

                    if confirmed_candidates:
                        best_signal, best_assessment = max(
                            confirmed_candidates,
                            key=lambda item: item[1].get("confidence", 0)
                        )

                        log_info(
                            f"[DOM] Validation confirmed for param={param}: "
                            f"{best_assessment.get('reason')}"
                        )

                        base = get_base_score("high")
                        conf = best_assessment.get("confidence", 0.95)
                        risk = calculate_risk(base, conf)

                        local_findings.append(validate_finding(Finding(
                            vuln_type="xss_dom_based",
                            severity="high",
                            parameter=param,
                            url=probe_url,
                            confidence=conf,
                            risk_score=risk,
                            payload=unique_marker,
                            evidence=best_assessment.get("evidence")
                        )))

                        dom_confirmed = 1
                    else:
                        best_signal, best_assessment = max(
                            assessed_signals,
                            key=lambda item: (
                                int(bool(item[0].direct_flow)),
                                item[0].confidence
                            )
                        )

                        log_info(
                            f"[DOM] Candidate rejected for param={param}: "
                            f"{best_assessment.get('reason')}"
                        )

                        try:
                            if not hasattr(profile, "dom_xss_signals"):
                                profile.dom_xss_signals = []

                            if not hasattr(profile, "_dom_xss_signal_keys"):
                                profile._dom_xss_signal_keys = set()

                            dom_signal_key = (
                                param,
                                probe_url,
                                best_signal.source,
                                best_signal.sink,
                                best_assessment.get("reason")
                            )

                            if dom_signal_key not in profile._dom_xss_signal_keys:
                                profile._dom_xss_signal_keys.add(dom_signal_key)
                                profile.dom_xss_signals.append({
                                    "parameter": param,
                                    "url": probe_url,
                                    "confidence": round(best_signal.confidence, 2),
                                    "sink": best_signal.sink,
                                    "source": best_signal.source,
                                    "snippet": best_signal.snippet,
                                    "reason": best_assessment.get("reason"),
                                    "direct_flow": bool(best_signal.direct_flow),
                                    "sanitized": bool(best_signal.sanitized)
                                })
                                dom_metadata = 1
                        except Exception:
                            pass
            except Exception:
                pass

            log_info(
                f"[DOM] Validation summary: param={param} | "
                f"confirmed={dom_confirmed} | metadata={dom_metadata}"
            )

            # ======================================================
            # SSTI
            # ======================================================

            ssti_confirmed = 0
            ssti_metadata = 0
            ssti_status = "skipped"
            ssti_reason = "mode_not_eligible"

            if self.mode not in ["balanced", "deep"]:
                ssti_reason = "mode_not_eligible"
            elif not adaptive.allow_ssti():
                ssti_reason = f"adaptive_gate_denied_tier={getattr(adaptive, 'tier', 'unknown')}"
            else:
                ssti_status = "executed"
                log_info("[Active] Running SSTI tests")

                ssti_tests = [
                    {
                        "family": "double_curly",
                        "probes": [
                            ("{{7*7}}", "49"),
                            ("{{21+21}}", "42")
                        ]
                    },
                    {
                        "family": "dollar_curly",
                        "probes": [
                            ("${7*7}", "49"),
                            ("${21+21}", "42")
                        ]
                    }
                ]
                ssti_reason = "no_template_evaluation"

                for family_test in ssti_tests:
                    family = family_test["family"]
                    family_marker = uuid.uuid4().hex[:6].upper()
                    successful_probes = []
                    last_reason = "no_template_evaluation"

                    for index, (expression, expected) in enumerate(family_test["probes"], start=1):
                        prefix = f"SSTI{family_marker}{index}A"
                        suffix = f"END{family_marker}{index}Z"
                        payload = f"{prefix}{expression}{suffix}"

                        test_params = build_params(base_params, param, payload)

                        test_url = urlunparse(parsed._replace(
                            query=urlencode(test_params, doseq=True)
                        ))

                        response = safe_get(test_url)

                        if response is None:
                            last_reason = "request_failed"
                            continue

                        evidence, rejection_reason = assess_ssti_response(
                            baseline_body,
                            response.get("body", ""),
                            baseline_status,
                            response.get("status_code"),
                            payload,
                            expression,
                            prefix,
                            suffix,
                            expected
                        )

                        if evidence:
                            successful_probes.append({
                                "payload": payload,
                                "expected": expected,
                                "evidence": evidence,
                                "url": test_url
                            })
                        else:
                            last_reason = rejection_reason or "no_template_evaluation"

                    if len(successful_probes) >= 2:
                        evidence = " | ".join(
                            probe["evidence"]
                            for probe in successful_probes[:2]
                        )
                        payloads = " | ".join(
                            probe["payload"]
                            for probe in successful_probes[:2]
                        )

                        log_ssti_validation(
                            f"param={param} family={family}",
                            "confirmed",
                            "two_distinct_template_evaluations"
                        )
                        ssti_reason = "two_distinct_template_evaluations"

                        base = get_base_score("high")
                        conf = 0.98
                        risk = calculate_risk(base, conf)

                        local_findings.append(validate_finding(Finding(
                            vuln_type="ssti",
                            severity="high",
                            parameter=param,
                            url=successful_probes[0]["url"],
                            confidence=conf,
                            risk_score=risk,
                            payload=payloads,
                            evidence=evidence
                        )))

                        ssti_confirmed = 1
                        break

                    if successful_probes:
                        log_ssti_validation(
                            f"param={param} family={family}",
                            "rejected",
                            f"single_template_evaluation_only ({last_reason})"
                        )

                        try:
                            if not hasattr(profile, "ssti_signals"):
                                profile.ssti_signals = []

                            if not hasattr(profile, "_ssti_signal_keys"):
                                profile._ssti_signal_keys = set()

                            best_probe = successful_probes[0]
                            ssti_signal_key = (
                                param,
                                best_probe["url"],
                                family,
                                "single_template_evaluation_only"
                            )

                            if ssti_signal_key not in profile._ssti_signal_keys:
                                profile._ssti_signal_keys.add(ssti_signal_key)
                                profile.ssti_signals.append({
                                    "parameter": param,
                                    "url": best_probe["url"],
                                    "family": family,
                                    "reason": "single_template_evaluation_only",
                                    "payload": best_probe["payload"],
                                    "evidence": best_probe["evidence"]
                                })
                                ssti_metadata = 1
                        except Exception:
                            pass
                    else:
                        log_ssti_validation(
                            f"param={param} family={family}",
                            "rejected",
                            last_reason
                        )

                    if last_reason:
                        ssti_reason = last_reason

            log_info(
                f"[SSTI] Validation summary: param={param} | "
                f"status={ssti_status} | confirmed={ssti_confirmed} | "
                f"metadata={ssti_metadata} | reason={ssti_reason}"
            )

            # ======================================================
            # HEADER INJECTION
            # ======================================================

            if self.mode in ["balanced", "deep"]:

                log_info("[Active] Running header injection tests")

                injected_header_name = "X-Injected-Header"
                injected_header_value = f"injected-{param.lower()[:12] or 'param'}"
                crlf_payload = f"test\r\n{injected_header_name}: {injected_header_value}"
                control_payload = f"test-{injected_header_name}-{injected_header_value}"

                test_params = build_params(base_params, param, crlf_payload)
                control_params = build_params(base_params, param, control_payload)

                test_url = urlunparse(parsed._replace(
                    query=urlencode(test_params, doseq=True)
                ))
                control_url = urlunparse(parsed._replace(
                    query=urlencode(control_params, doseq=True)
                ))

                # ==============================
                # UPDATED: Guarded request
                # ==============================
                response = safe_get(test_url)
                control_response = safe_get(control_url)

                if response is None or control_response is None:
                    log_info("[Header] Candidate rejected: missing validation response")
                    log_info(f"[Header] Validation summary: param={param} | confirmed=0 | metadata=0")
                else:
                    header_analysis = self.header_injection_detected(
                        baseline_headers,
                        control_response.get("headers", {}),
                        response.get("headers", {}),
                        injected_header_name,
                        injected_header_value
                    )

                    if header_analysis.get("confirmed"):
                        log_info(
                            f"[Header] Injected header observed: "
                            f"{header_analysis.get('observed_header')}: {header_analysis.get('observed_value')}"
                        )

                        base = get_base_score("high")
                        conf = 0.99
                        risk = calculate_risk(base, conf)

                        local_findings.append(validate_finding(Finding(
                            vuln_type="header_injection",
                            severity="high",
                            parameter=param,
                            url=test_url,
                            confidence=conf,
                            risk_score=risk,
                            payload=crlf_payload,
                            evidence=header_analysis.get("delta")
                        )))

                        log_info(f"[Header] Validation summary: param={param} | confirmed=1 | metadata=0")
                    else:
                        log_info(f"[Header] Candidate rejected: {header_analysis.get('reason')}")

                        changed_headers = header_analysis.get("changed_headers") or []
                        if changed_headers:
                            try:
                                if not hasattr(profile, "header_injection_signals"):
                                    profile.header_injection_signals = []

                                profile.header_injection_signals.append({
                                    "parameter": param,
                                    "url": test_url,
                                    "type": "header_injection_possible",
                                    "reason": header_analysis.get("reason"),
                                    "changed_headers": changed_headers[:3]
                                })
                            except Exception:
                                pass

                        log_info(
                            f"[Header] Validation summary: param={param} | "
                            f"confirmed=0 | metadata={1 if changed_headers else 0}"
                        )

            # ======================================================
            # DEDUP SAFE APPEND
            # ======================================================

            with self.lock:
                for f in local_findings:
                    if f is None:
                        log_info(f"[Validator] Rejected finding for parameter: {param}")
                        continue

                    if f.fingerprint not in seen_fingerprints:
                        seen_fingerprints.add(f.fingerprint)
                        findings.append(f)

        # ======================================================
        # Proper concurrent execution
        # ======================================================

        param_list = list(params.keys())

        if not param_list:
            return findings

        if time_budget_reached():
            return findings

        if self.mode == "quick":
            worker_count = min(3, len(param_list))
        elif self.mode == "balanced":
            worker_count = min(1 if reduced_api_scan else 2, len(param_list))
        else:
            worker_count = min(self.max_workers, len(param_list))

        with ThreadPoolExecutor(max_workers=worker_count) as executor:

            futures = []

            for param in param_list:
                futures.append(executor.submit(process_param, param))

            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    log_info(f"[Active] Worker error: {e}")

        return findings
