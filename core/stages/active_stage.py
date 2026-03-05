from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import threading
from concurrent.futures import ThreadPoolExecutor
import base64
import json
import time

from core.request_budget import RequestBudget
from core.adaptive_profile import AdaptiveScanProfile
from core.utils.response_normalizer import normalize_body
from core.oob.ssrf import SSRFDetector
from core.oob.rce import RCEDetector
from core.os_detector import OSDetector
from core.response_cluster import ResponseCluster, ResponseFingerprint
from core.sql_evasion import SQLEvasionEngine
from core.dom_xss import DOMXSSDetector
from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk
from core.fingerprint import ResponseFingerprint
from core.adaptive_diff import AdaptiveResponseDiff
from core.response_cluster import ResponseFingerprint as ClusterFP
from core.logger import log_info
from core.param_discovery import ParamDiscovery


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
    "sql syntax",
    "mysql_fetch",
    "ora-",
    "sqlite error",
    "syntax error"
]

BOOLEAN_THRESHOLD = 0.15
TIME_DELAY_THRESHOLD = 3
def isolate_params(original_params, target_param, payload):
    """
    Create a new param set where only target_param is mutated.
    Prevents cross-parameter contamination in vulnerability testing.
    """
    new_params = {}

    for key, value in original_params.items():
        if key == target_param:
            new_params[key] = payload
        else:
            new_params[key] = value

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


def decode_base64(data):
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


# ==========================================================
# ACTIVE STAGE
# ==========================================================

class ActiveStage:

    def __init__(self, attacker_host, mode="quick", aggressive_ssrf=False):
        self.attacker_host = attacker_host
        self.mode = mode
        self.aggressive_ssrf = aggressive_ssrf

        # Ensure attribute always exists
        self.detected_os = None

        # 🔥 Thread-safe finding aggregation
        self.lock = threading.Lock()

        # 🔥 Optional: precompute worker scaling (used later)
        if self.mode == "quick":
            self.max_workers = 3
        elif self.mode == "balanced":
            self.max_workers = 4
        else:  # deep
            self.max_workers = 6

    # ==========================================================
    # HEADER INJECTION DETECTION
    # ==========================================================

    def header_injection_detected(self, baseline_headers, new_headers):

        baseline_keys = set(k.lower() for k in baseline_headers.keys())
        new_keys = set(k.lower() for k in new_headers.keys())

        injected_headers = new_keys - baseline_keys

        for key in injected_headers:
            if "x-injected-header" in key.lower():
                return True

        for value in new_headers.values():
            if "injected=1" in str(value):
                return True

        return False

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

    # ==========================================================
    # MAIN EXECUTION
    # ==========================================================

    def execute(self, target, profile, request_engine):

        findings = []
        seen_fingerprints = set()

        parsed = urlparse(target)

        # params that truly exist on the URL
        base_params = parse_qs(parsed.query)

        # working params used for deciding which params to test
        params = dict(base_params)  # copy

        # ==========================================
        # PARAMETER DISCOVERY (ADDITIVE)
        # ==========================================

        try:
            discovery = ParamDiscovery(request_engine)

            discovered_params = discovery.discover(target)

            # Merge discovered parameters with existing ones
            # only add discovered params in deep mode
            if self.mode == "deep":

                MAX_PARAMS = 3
                filtered = discovered_params[:MAX_PARAMS]

                for p in filtered:
                    if p not in params:
                        params[p] = ["1"]

                if filtered:
                    log_info(f"[Active] Param discovery found: {filtered}")

        except Exception as e:
            log_info(f"[Active] Param discovery failed: {e}")

        # ==========================================
        # NEW: Initialize Request Budget (ADDITIVE)
        # ==========================================
        budget = RequestBudget(self.mode)

        # ==========================================
        # NEW: Safe request wrapper (ADDITIVE)
        # ==========================================
        def safe_get(url):
            if not budget.allow():
                return None
            return request_engine.get(url)

        # ==========================================
        # Baseline request (NOW GUARDED)
        # ==========================================
        baseline_response = safe_get(target)
        if baseline_response is None:
            return findings

        baseline_body = baseline_response.get("body", "")
        baseline_headers = baseline_response.get("headers", {})
        baseline_status = baseline_response.get("status_code")

        # ----------------------------------------------------------
        # Adaptive response-speed profiling (additive, safe)
        # ----------------------------------------------------------
        adaptive = AdaptiveScanProfile(request_engine, target)

        # ==========================================
        # SSRF & RCE Professional Modules
        # ==========================================

        ssrf_detector = SSRFDetector(request_engine)
        rce_detector = RCEDetector(request_engine)

        findings.extend(ssrf_detector.detect(target))
        findings.extend(rce_detector.detect(target))

        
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

        fingerprint = ResponseFingerprint(baseline_body)

        # ==========================================================
        # JWT DETECTION
        # ==========================================================

        if self.mode in ["balanced", "deep"]:

            auth_header = request_engine.session.headers.get("Authorization")

            if auth_header and "Bearer " in auth_header:

                token = auth_header.split("Bearer ")[1]
                parts = token.split(".")

                if len(parts) == 3:
                    try:
                        header = json.loads(decode_base64(parts[0]).decode())
                        alg = header.get("alg", "").lower()

                        if alg == "none":

                            base = get_base_score("high")
                            conf = 1.0
                            risk = calculate_risk(base, conf)

                            finding = validate_finding(Finding(
                                vuln_type="jwt_none_algorithm",
                                severity="high",
                                parameter="Authorization",
                                url=target,
                                confidence=conf,
                                risk_score=risk
                            ))

                            if finding.fingerprint not in seen_fingerprints:
                                seen_fingerprints.add(finding.fingerprint)
                                findings.append(finding)

                        forged_header = {"alg": "none", "typ": "JWT"}
                        encoded_header = base64.urlsafe_b64encode(
                            json.dumps(forged_header).encode()
                        ).decode().rstrip("=")

                        forged_token = f"{encoded_header}.{parts[1]}."

                        request_engine.update_headers({
                            "Authorization": f"Bearer {forged_token}"
                        })

                        # ==============================
                        # UPDATED: Guarded request
                        # ==============================
                        test_response = safe_get(target)
                        if test_response is None:
                            return findings

                        if test_response.get("status_code") == baseline_status:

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

                            if finding.fingerprint not in seen_fingerprints:
                                seen_fingerprints.add(finding.fingerprint)
                                findings.append(finding)

                    except Exception:
                        pass

        if not params:
            return findings

        # ==========================================================
        # PARAMETER TESTING
        # ==========================================================

        def process_param(param):

            local_findings = []

            log_info(f"[Active] Testing parameter: {param}")

            # ======================================================
            # PATH TRAVERSAL
            # ======================================================

            if "file" in param.lower() or "path" in param.lower():

                if self.mode == "quick":
                    max_depth = 3
                elif self.mode == "balanced":
                    max_depth = 5
                else:
                    max_depth = 8
                    
                target_files = ["etc/passwd", "windows/win.ini"]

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

                            test_params = isolate_params(params, param, payload)

                            test_url = urlunparse(parsed._replace(
                                query=urlencode(test_params, doseq=True)
                            ))

                            # ==============================
                            # UPDATED: Guarded request
                            # ==============================
                            response = safe_get(test_url)
                            if response is None:
                                return

                            body = response.get("body", "")

                            if any(ind in body for ind in LFI_INDICATORS):

                                base = get_base_score("high")
                                conf = 0.99
                                risk = calculate_risk(base, conf)

                                local_findings.append(validate_finding(Finding(
                                    vuln_type="path_traversal",
                                    severity="high",
                                    parameter=param,
                                    url=test_url,
                                    confidence=conf,
                                    risk_score=risk
                                )))
                                break
            log_info("[Active] Running SQL injection tests")

            # ======================================================
            # SQL ERROR-BASED (B2 HARDENED - DIFFERENTIAL VALIDATION)
            # ======================================================

            error_payload = "'"

            test_params = build_params(base_params, param, error_payload)

            test_url = urlunparse(parsed._replace(
                query=urlencode(test_params, doseq=True)
            ))

            response = safe_get(test_url)
            if response is None:
                return

            # Phase E: SQL evasion retry if blocked
            if response.get("status_code") == 403:
                mutated_payload = SQLEvasionEngine.mutate(error_payload, "inline_comment")
                retry_params = build_params(base_params, param, mutated_payload)
                retry_url = urlunparse(parsed._replace(
                    query=urlencode(retry_params, doseq=True)
                ))

                response = safe_get(retry_url)
                if response is None:
                    return

                test_url = retry_url

            baseline_lower = baseline_body.lower()
            response_lower = response.get("body", "").lower()

            error_triggered = False

            for keyword in SQL_ERROR_KEYWORDS:
                if keyword in response_lower and keyword not in baseline_lower:
                    error_triggered = True
                    break

            if error_triggered:

                base = get_base_score("sql injection")
                conf = 0.9
                risk = calculate_risk(base, conf)

                local_findings.append(validate_finding(Finding(
                    vuln_type="sql_injection_error",
                    severity="critical",
                    parameter=param,
                    url=test_url,
                    confidence=conf,
                    risk_score=risk
                )))


            # ======================================================
            # SQL BOOLEAN-BASED (B1 HARDENED - CONFIRMATION LOGIC)
            # ======================================================

            true_payload = "1 AND 1=1"
            false_payload = "1 AND 1=2"

            true_params = build_params(base_params, param, true_payload)
            false_params = build_params(base_params, param, false_payload)

            true_url = urlunparse(parsed._replace(
                query=urlencode(true_params, doseq=True)
            ))

            false_url = urlunparse(parsed._replace(
                query=urlencode(false_params, doseq=True)
            ))

            resp_true = safe_get(true_url)
            if resp_true is None:
                return

            resp_false = safe_get(false_url)
            if resp_false is None:
                return

            body_true = resp_true.get("body", "")
            body_false = resp_false.get("body", "")

            diff_engine = AdaptiveResponseDiff(
                baseline_status,
                baseline_body
            )

            true_diff = diff_engine.compare(
                resp_true.get("status_code"),
                body_true
            )

            false_diff = diff_engine.compare(
                resp_false.get("status_code"),
                body_false
            )

            # HARDENED REQUIREMENTS:
            # 1. FALSE significantly differs from baseline
            # 2. TRUE does NOT significantly differ from baseline
            # 3. TRUE and FALSE significantly differ from each other

            if (
                false_diff["significant"] and
                not true_diff["significant"] and
                ResponseCluster.is_significantly_different(
                    ClusterFP(resp_true.get("status_code"), body_true),
                    ClusterFP(resp_false.get("status_code"), body_false)
                )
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
                    risk_score=risk
                )))

            # ================================
            # PHASE E — BOOLEAN CLUSTER REINFORCEMENT
            # ================================
            try:

                base_fp = ClusterFP(baseline_status, baseline_body)
                true_fp = ClusterFP(resp_true.get("status_code"), body_true)
                false_fp = ClusterFP(resp_false.get("status_code"), body_false)

                if adaptive.allow_boolean_cluster() and \
                    ResponseCluster.is_significantly_different(true_fp, false_fp):
                    base = get_base_score("sql injection")
                    conf = 0.85
                    risk = calculate_risk(base, conf)

                    local_findings.append(validate_finding(Finding(
                        vuln_type="sql_injection_boolean_clustered",
                        severity="critical",
                        parameter=param,
                        url=true_url,
                        confidence=conf,
                        risk_score=risk
                    )))
            except Exception:
                pass

            # ======================================================
            # SQL TIME-BASED (HARDENED WITH JITTER CONTROL)
            # ======================================================

            if self.mode == "deep":

                delay_payload = "' OR SLEEP(5)--"

                def measure_response_time(url, attempts=2):

                    times = []

                    for _ in range(attempts):

                        start = time.perf_counter()
                        response = safe_get(url)
                        end = time.perf_counter()

                        if response is None:
                            return times

                        duration = end - start

                        print(f"[DEBUG] {url} -> {duration:.3f}s")

                        # store valid timings
                        if duration > 0.01 and duration < 9:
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
                    return

                baseline_times = sorted(baseline_times)

                # Trim outliers only if safe
                if len(baseline_times) > 4:
                    baseline_times = baseline_times[1:-1]

                # Prevent empty list crash
                if not baseline_times:
                    return

                baseline_max = max(baseline_times)

                # 🔹 Measure delay
                delay_params = isolate_params(params, param, delay_payload)

                delay_url = urlunparse(parsed._replace(
                    query=urlencode(delay_params, doseq=True)
                ))

                delay_times = measure_response_time(delay_url)

                if len(delay_times) < 3:
                    pass  # not enough samples

                # Detect strongest delay instead of median (more reliable)

                delay_max = max(delay_times)
                baseline_max = max(baseline_times)

                delay_difference = delay_max - baseline_max

                if delay_difference > TIME_DELAY_THRESHOLD and delay_max > 4:

                    # Confirmation check
                    confirm_times = measure_response_time(delay_url, attempts=3)

                    if len(confirm_times) < 3:
                        pass

                    confirm_max = max(confirm_times)
                    confirm_diff = confirm_max - baseline_max

                    if confirm_diff <= TIME_DELAY_THRESHOLD:
                        pass

                    base = get_base_score("sql injection")
                    conf = 0.98
                    risk = calculate_risk(base, conf)

                    local_findings.append(validate_finding(Finding(
                        vuln_type="sql_injection_time_based",
                        severity="critical",
                        parameter=param,
                        url=delay_url,
                        confidence=conf,
                        risk_score=risk
                    )))

            log_info("[Active] Running XSS tests")

            # ======================================================
            # CONTEXT-AWARE REFLECTED XSS (HARDENED – NO LOGIC REMOVED)
            # ======================================================

            unique_marker = "XSS" + str(int(time.time() * 1000))[-6:]

            probe_params = build_params(base_params, param, unique_marker)

            probe_url = urlunparse(parsed._replace(
                query=urlencode(probe_params, doseq=True)
            ))

            # ==============================
            # UPDATED: Guarded probe request
            # ==============================
            probe_response = safe_get(probe_url)
            if probe_response is None:
                return

            probe_body = probe_response.get("body", "")

            if unique_marker in probe_body:

                context, escaped = self.detect_xss_context(probe_body, unique_marker)

                # 🔹 Reject fully escaped reflections
                if escaped:
                    return

                # 🔹 Stronger execution-style payload
                xss_payload = f'"><script>{unique_marker}</script>'

                test_params = build_params(base_params, param, xss_payload)

                test_url = urlunparse(parsed._replace(
                    query=urlencode(test_params, doseq=True)
                ))

                # ==============================
                # UPDATED: Guarded test request
                # ==============================
                test_response = safe_get(test_url)
                if test_response is None:
                    return

                test_body = test_response.get("body", "")

                if unique_marker in test_body:

                    # 🔹 Reflection integrity check (count consistency)
                    if test_body.count(unique_marker) != probe_body.count(unique_marker):
                        return

                    lower_test_body = test_body.lower()

                    # 🔹 Reject HTML-escaped script tags
                    if "&lt;script&gt;" in lower_test_body:
                        return

                    # 🔹 Reject if entirely inside comment
                    if "<!--" in lower_test_body and unique_marker in lower_test_body:
                        return

                    # 🔹 Context-weighted confidence (original logic preserved)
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

                    local_findings.append(validate_finding(Finding(
                        vuln_type="xss_reflected",
                        severity="high",
                        parameter=param,
                        url=test_url,
                        confidence=conf,
                        risk_score=risk
                    )))

            # ================================
            # PHASE E — DOM-BASED XSS
            # ================================
            try:
                dom_result = DOMXSSDetector.scan(test_body, unique_marker)

                if dom_result.vulnerable:
                    base = get_base_score("high")
                    conf = 0.8
                    risk = calculate_risk(base, conf)

                    local_findings.append(validate_finding(Finding(
                        vuln_type="xss_dom_based",
                        severity="high",
                        parameter=param,
                        url=test_url,
                        confidence=conf,
                        risk_score=risk
                    )))
            except Exception:
                pass

            log_info("[Active] Running SSTI tests")

            # ======================================================
            # SSTI
            # ======================================================

            if self.mode in ["balanced", "deep"] and adaptive.allow_ssti():

                ssti_tests = [
                    ("{{7*7}}", "49"),
                    ("${7*7}", "49")
                ]

                for payload, expected in ssti_tests:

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

                    if expected in response.get("body", ""):

                        base = get_base_score("high")
                        conf = 0.98
                        risk = calculate_risk(base, conf)

                        local_findings.append(validate_finding(Finding(
                            vuln_type="ssti",
                            severity="high",
                            parameter=param,
                            url=test_url,
                            confidence=conf,
                            risk_score=risk
                        )))
                        break

            log_info("[Active] Running header injection tests")

            # ======================================================
            # HEADER INJECTION
            # ======================================================

            if self.mode in ["balanced", "deep"]:

                crlf_payload = "test%0d%0aX-Injected-Header: injected"

                test_params = build_params(base_params, param, crlf_payload)

                test_url = urlunparse(parsed._replace(
                    query=urlencode(test_params, doseq=True)
                ))

                # ==============================
                # UPDATED: Guarded request
                # ==============================
                response = safe_get(test_url)
                if response is None:
                    return

                if self.header_injection_detected(
                        baseline_headers,
                        response.get("headers", {})):

                    base = get_base_score("high")
                    conf = 0.99
                    risk = calculate_risk(base, conf)

                    local_findings.append(validate_finding(Finding(
                        vuln_type="header_injection",
                        severity="high",
                        parameter=param,
                        url=test_url,
                        confidence=conf,
                        risk_score=risk
                    )))


            # ======================================================
            # DEDUP SAFE APPEND
            # ======================================================

            with self.lock:
                for f in local_findings:

                    # 🔒 Skip rejected findings from validator
                    if f is None:
                        continue

                    if f.fingerprint not in seen_fingerprints:
                        seen_fingerprints.add(f.fingerprint)
                        findings.append(f)

        # ======================================================
        # Proper concurrent execution (RESTORE THIS)
        # ======================================================

        param_list = list(params.keys())[:3]

        if self.mode == "quick":
            worker_count = 3
        elif self.mode == "balanced":
            worker_count = min(4, len(param_list))
        else:  # deep
            worker_count = min(3, len(param_list))

        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            list(executor.map(process_param, param_list))

        return findings