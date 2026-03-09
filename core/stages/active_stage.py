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

            # ==========================================
            # PARAMETER DISCOVERY CACHE (PER DOMAIN)
            # ==========================================

            domain = parsed.netloc

            if not hasattr(ActiveStage, "_domain_param_cache"):
                ActiveStage._domain_param_cache = {}

            # Discover params only once per domain
            if domain not in ActiveStage._domain_param_cache:

                discovery = ParamDiscovery(request_engine)
                discovered = discovery.discover(target) or []

                ActiveStage._domain_param_cache[domain] = discovered

            discovered_params = ActiveStage._domain_param_cache[domain]

            real_params = set(base_params.keys())

            # ------------------------------------------
            # PARAMETER SELECTION
            # ------------------------------------------

            # If the URL already contains parameters
            if real_params:

                filtered = list(real_params)

                if self.mode == "quick":
                    filtered = filtered[:3]

                elif self.mode == "balanced":
                    filtered = filtered[:2]

            # If URL has no parameters
            else:

                if self.mode == "quick":
                    filtered = discovered_params[:3]

                elif self.mode == "balanced":
                    filtered = discovered_params[:3]

                else:
                    filtered = discovered_params[:5]

            # ------------------------------------------
            # Inject parameters into testing set
            # ------------------------------------------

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

            response = request_engine.get(url)

            # small delay to prevent thread bursts
            time.sleep(0.02)

            return response

        # ==========================================
        # Baseline request (NOW GUARDED)
        # ==========================================
        baseline_response = safe_get(target)

        if baseline_response is None:
            return findings

        baseline_body = baseline_response.get("body", "")
        baseline_headers = baseline_response.get("headers", {})
        baseline_status = baseline_response.get("status_code")

        # ==========================================
        # JavaScript Secret Discovery
        # ==========================================

        try:

            secrets = JSSecretExtractor.extract(baseline_body)

            if secrets:

                log_info(f"[Passive] Secrets discovered: {len(secrets)}")

                for secret in secrets:

                    findings.append(validate_finding(Finding(
                        vuln_type="exposed_secret",
                        severity="high",
                        parameter=secret["type"],
                        url=target,
                        confidence=0.9,
                        risk_score=calculate_risk(
                            get_base_score("sensitive data exposure"),
                            0.9
                        )
                    )))

        except Exception:
            pass

        # ================================
        # PHASE 0 — PATH INJECTION
        # ================================

        try:

            parsed_path = urlparse(target)
            base_path = parsed_path.path.rstrip("/")

            if not base_path:
                base_path = "/"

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

                if status >= 500 or "root:x:" in body or "syntax" in body.lower():

                    base = get_base_score("high")
                    conf = 0.8
                    risk = calculate_risk(base, conf)

                    findings.append(validate_finding(Finding(
                        vuln_type="path_injection",
                        severity="high",
                        parameter="URL_PATH",
                        url=injected_url,
                        confidence=conf,
                        risk_score=risk
                    )))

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

            params = ParamRiskRanker.rank(params)

            log_info(f"[Active] Parameters ranked (high-risk first): {list(params.keys())}")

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

        for raw_cookie in cookies:

            try:
                cookie_name = raw_cookie.split("=")[0]
            except Exception:
                continue

            payload = "XSSCOOKIE"

            request_engine.set_cookie(
                cookie_name,
                payload,
                domain=urlparse(target).hostname
            )

            response = request_engine.get(target, use_cache=False)

            if not response:
                continue

            body = response.get("body", "")

            if payload in body:

                findings.append(validate_finding(Finding(
                    vuln_type="cookie_reflection",
                    severity="medium",
                    parameter=cookie_name,
                    url=target,
                    confidence=0.85,
                    risk_score=calculate_risk(
                        get_base_score("xss"),
                        0.85
                    )
                )))
       
        # ==========================================
        # JSON API DISCOVERY
        # ==========================================

        content_type = baseline_response.get("headers", {}).get("Content-Type", "").lower()

        json_payload = None

        if "application/json" in content_type:

            try:
                json_payload = json.loads(baseline_body)
            except Exception:
                json_payload = None

        # ==========================================
        # JSON API INJECTION
        # ==========================================

        if isinstance(json_payload, dict):

            log_info("[Active] JSON API detected")

            for key in json_payload.keys():

                test_payload = json_payload.copy()
                test_payload[key] = "'"

                response = request_engine.post(
                    target,
                    json=test_payload,
                    headers={"Content-Type": "application/json"}
                )

                if not response:
                    continue

                body = response.get("body", "").lower()

                for keyword in [
                    "sql syntax",
                    "mysql_fetch",
                    "sqlite error",
                    "syntax error",
                    "postgresql"
                ]:

                    if keyword in body:

                        findings.append(validate_finding(Finding(
                            vuln_type="json_sql_injection",
                            severity="critical",
                            parameter=key,
                            url=target,
                            confidence=0.9,
                            risk_score=calculate_risk(
                                get_base_score("sql injection"),
                                0.9
                            )
                        )))

                        break

        # ==========================================
        # FORM DISCOVERY
        # ==========================================

        forms = FormParser.extract_forms(baseline_body, target)

        if forms:
            log_info(f"[Active] Forms discovered: {len(forms)}")

        # ==========================================
        # POST FORM TESTING
        # ==========================================

        for form in forms:

            if form["method"] != "post":
                continue

            action = form["action"]
            form_params = form["params"]

            if not form_params:
                continue

            log_info(f"[Active] Testing POST form: {action}")

            base_data = {p: "1" for p in form_params}

            for param in form_params:

                test_data = base_data.copy()
                test_data[param] = "'"

                response = request_engine.post(action, data=test_data)

                if not response:
                    continue

                body = response.get("body", "").lower()

                for err in [
                    "sql syntax",
                    "mysql_fetch",
                    "sqlite error",
                    "syntax error",
                    "postgresql"
                ]:

                    if err in body:

                        findings.append(validate_finding(Finding(
                            vuln_type="sql_injection_post",
                            severity="critical",
                            parameter=param,
                            url=action,
                            confidence=0.9,
                            risk_score=calculate_risk(
                                get_base_score("sql injection"),
                                0.9
                            )
                        )))

                        break
        # ==========================================
        # HEADER FUZZING
        # ==========================================
        
        original_headers = dict(request_engine.session.headers)

        header_payloads = {
            "X-Forwarded-Host": "evil.com",
            "X-Original-URL": "/admin",
            "X-Rewrite-URL": "/admin",
            "X-Host": "evil.com",
            "X-Forwarded-For": "127.0.0.1"
        }
        
        for header, payload in header_payloads.items():

            try:

                request_engine.update_headers({
                    header: payload
                })

                response = safe_get(target)

                if response is None:
                    continue

                body = response.get("body", "")
                status = response.get("status_code", 0)

                if status != baseline_status or len(body) != len(baseline_body):

                    base = get_base_score("medium")
                    conf = 0.7
                    risk = calculate_risk(base, conf)

                    finding = validate_finding(Finding(
                        vuln_type="header_injection_behavior_change",
                        severity="medium",
                        parameter=header,
                        url=target,
                        confidence=conf,
                        risk_score=risk
                    ))

                    if finding and finding.fingerprint not in seen_fingerprints:
                        seen_fingerprints.add(finding.fingerprint)
                        findings.append(finding)

            except Exception:
                pass
            
        request_engine.session.headers.clear()
        request_engine.session.headers.update(original_headers)

        # ----------------------------------------------------------
        # Adaptive response-speed profiling (additive, safe)
        # ----------------------------------------------------------
        adaptive = profile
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

        # fingerprint = BodyFingerprint(baseline_body)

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

                            if finding is not None and finding.fingerprint not in seen_fingerprints:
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
                            pass

                        if test_response and test_response.get("status_code") == baseline_status:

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

                    except Exception:
                        pass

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

                    base_fp = ClusterFP(baseline_status, normalized_baseline_body)
                    true_fp = ClusterFP(resp_true.get("status_code"), body_true)
                    false_fp = ClusterFP(resp_false.get("status_code"), body_false)

                    if (
                        adaptive.allow_boolean_cluster()
                        and not ResponseCluster.is_significantly_different(base_fp, true_fp)
                        and ResponseCluster.is_significantly_different(base_fp, false_fp)
                        and ResponseCluster.is_significantly_different(true_fp, false_fp)
                    ):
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

                def measure_response_time(url, attempts=3):

                    times = []

                    for _ in range(attempts):

                        if not budget.allow():
                            return times

                        start = time.perf_counter()

                        response = request_engine.get(url, use_cache=False)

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
                    return

                # Detect strongest delay instead of median (more reliable)

                delay_max = max(delay_times)
                baseline_max = max(baseline_times)

                delay_difference = delay_max - baseline_max

                if delay_difference > TIME_DELAY_THRESHOLD and delay_max > 4:

                    # Confirmation check
                    confirm_times = measure_response_time(delay_url, attempts=3)

                    if len(confirm_times) < 3:
                        return

                    confirm_max = max(confirm_times)
                    confirm_diff = confirm_max - baseline_max

                    if confirm_diff <= TIME_DELAY_THRESHOLD:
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
                        risk_score=risk
                    )))

            # ======================================================
            # IDOR DETECTION
            # ======================================================

            try:

                idor_result = IDORDetector.test(
                    target,
                    parsed,
                    dict(base_params),
                    param,
                    request_engine
                )

                if idor_result:

                    base = get_base_score("medium")
                    conf = 0.7
                    risk = calculate_risk(base, conf)

                    local_findings.append(validate_finding(Finding(
                        vuln_type="idor",
                        severity="medium",
                        parameter=param,
                        url=idor_result["url"],
                        confidence=conf,
                        risk_score=risk
                    )))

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

            # ==============================
            # UPDATED: Guarded probe request
            # ==============================
            probe_response = safe_get(probe_url)
            if probe_response is None:
                return

            probe_body = probe_response.get("body", "")

            test_body = None
            test_url = None

            if unique_marker in probe_body:

                context, escaped = self.detect_xss_context(probe_body, unique_marker)

                if escaped:
                    pass

                xss_payload = f'"><script>{unique_marker}</script>'

                test_params = build_params(base_params, param, xss_payload)

                test_url = urlunparse(parsed._replace(
                    query=urlencode(test_params, doseq=True)
                ))

                test_response = safe_get(test_url)
                if test_response is None:
                    pass

                test_body = test_response.get("body", "")

                if unique_marker in test_body:

                    if test_body.count(unique_marker) != probe_body.count(unique_marker):
                        return

                    lower_test_body = test_body.lower()

                    if "&lt;script&gt;" in lower_test_body:
                        return

                    if "<!--" in lower_test_body and unique_marker in lower_test_body:
                        return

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
                        if test_body:

                            dom_detector = DOMXSSDetector()
                            signals = dom_detector.scan(test_body)

                            if signals:

                                signal = signals[0]

                                base = get_base_score("high")
                                conf = round(signal.confidence, 2)
                                risk = calculate_risk(base, conf)

                                local_findings.append(validate_finding(Finding(
                                    vuln_type="xss_dom_based",
                                    severity="high",
                                    parameter=param,
                                    url=test_url,
                                    confidence=conf,
                                    risk_score=risk,
                                    evidence=signal.snippet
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

                    body = response.get("body", "")

                    if (
                        expected in body
                        and expected not in baseline_body
                    ):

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

        if self.mode == "quick":
            worker_count = min(3, len(param_list))
        elif self.mode == "balanced":
            worker_count = min(4, len(param_list))
        else:
            worker_count = min(self.max_workers, len(param_list))

        with ThreadPoolExecutor(max_workers=worker_count) as executor:

            futures  = []

            for param in param_list:
                futures.append(executor.submit(process_param, param))

            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    log_info(f"[Active] Worker error: {e}")
        
        # ==========================================
        # FORM POST SCANNING
        # ==========================================

        #for form in forms:

            #if form["method"] != "post":
                continue

            #for param in form["params"]:

                payload = "'"

                data = {}

                for p in form["params"]:
                    data[p] = "1"

                data[param] = payload

                try:

                    response = request_engine.post(
                        form["action"],
                        data=data
                    )

                    if response is None:
                        continue

                    body = response.get("body", "").lower()

                    for keyword in SQL_ERROR_KEYWORDS:

                        if keyword in body:

                            base = get_base_score("sql injection")
                            conf = 0.9
                            risk = calculate_risk(base, conf)

                            findings.append(validate_finding(Finding(
                                vuln_type="sql_injection_post",
                                severity="critical",
                                parameter=param,
                                url=form["action"],
                                confidence=conf,
                                risk_score=risk
                            )))

                            break

                except Exception:
                    pass

        return findings