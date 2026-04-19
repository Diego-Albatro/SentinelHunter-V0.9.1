import base64
import json
import re
import uuid
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk
from core.form_parser import FormParser
from core.js_endpoint_extractor import JSEndpointExtractor
from core.logger import log_info
from core.waf_detector import WAFDetector


CONFIG_CONTAINER_MARKERS = (
    "__config__",
    "window.__config__",
    "__flags__",
    "window.__flags__",
    "__next_data__",
    "__preloaded_state__"
)
CONFIG_KEY_MARKERS = (
    "apikey",
    "clientid",
    "baseurl"
)
CONFIG_SERVICE_MARKERS = (
    "auth",
    "api",
    "cart",
    "profile",
    "redsky"
)
SERVICE_URL_RE = re.compile(
    r"https?://[a-z0-9._/-]*(auth|api|cart|profile|redsky)[a-z0-9._/-]*",
    re.IGNORECASE
)
COOKIE_HEADER_SPLIT_RE = re.compile(r",(?=\s*[^;,=\s]+=)")
WEAK_GENERIC_PATH_NAMES = {"s", "r", "go", "api", "rest"}
WEAK_GENERIC_PATH_MARKERS = ("bootstrap", "loader", "redirect", "shell")


def _site_root(url):
    parsed = urlparse(str(url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return str(url or "").strip()

    return urlunparse(parsed._replace(path="/", params="", query="", fragment=""))


def _is_weak_generic_endpoint(url):
    parsed = urlparse(str(url or "").strip())
    path = (parsed.path or "/").strip()
    stripped = path.strip("/")

    if not stripped:
        return False

    lower_path = stripped.lower()
    segments = [segment for segment in lower_path.split("/") if segment]
    last_segment = segments[-1] if segments else lower_path

    if len(stripped) < 3:
        return True

    if last_segment in WEAK_GENERIC_PATH_NAMES:
        return True

    return any(marker in lower_path for marker in WEAK_GENERIC_PATH_MARKERS)


def _prefer_human_endpoint(candidate_urls, fallback_url):
    candidates = [str(url or "").strip() for url in list(candidate_urls or [])]
    fallback = str(fallback_url or "").strip()

    for candidate in candidates:
        if candidate and not _is_weak_generic_endpoint(candidate):
            return candidate

    if fallback and not _is_weak_generic_endpoint(fallback):
        return fallback

    root_source = fallback or next((candidate for candidate in candidates if candidate), "")
    return _site_root(root_source) or root_source


def try_decode_jwt_header(token: str):
    try:
        raw_token = str(token or "").strip().strip('"').strip("'")
        parts = raw_token.split(".")
        if len(parts) < 2:
            return None

        header_segment = parts[0]
        padding = "=" * (-len(header_segment) % 4)
        decoded = base64.urlsafe_b64decode(header_segment + padding)
        payload = json.loads(decoded.decode("utf-8", errors="replace"))

        if isinstance(payload, dict):
            return payload
    except Exception:
        return None

    return None


def _extract_set_cookie_pairs(response):
    set_cookie_headers = []
    response = response or {}
    headers = response.get("headers", {}) or {}
    explicit_set_cookie = response.get("set_cookie")

    def add_cookie_values(value):
        if isinstance(value, (list, tuple)):
            for item in value:
                add_cookie_values(item)
            return

        if not value:
            return

        cookie_text = str(value)
        lines = [line.strip() for line in cookie_text.splitlines() if line.strip()]

        if lines:
            for line in lines:
                set_cookie_headers.extend(
                    segment.strip()
                    for segment in COOKIE_HEADER_SPLIT_RE.split(line)
                    if segment.strip()
                )
        else:
            set_cookie_headers.extend(
                segment.strip()
                for segment in COOKIE_HEADER_SPLIT_RE.split(cookie_text)
                if segment.strip()
            )

    add_cookie_values(explicit_set_cookie)

    for key, value in headers.items():
        if str(key or "").lower() != "set-cookie":
            continue

        add_cookie_values(value)

    deduped_headers = []
    seen = set()
    for header in set_cookie_headers:
        if header in seen:
            continue
        seen.add(header)
        deduped_headers.append(header)

    cookie_pairs = []
    seen_pairs = set()

    for header in deduped_headers:
        cookie_pair = str(header).split(";", 1)[0].strip()
        if "=" not in cookie_pair:
            continue

        cookie_name, cookie_value = cookie_pair.split("=", 1)
        cookie_name = cookie_name.strip() or "cookie"
        cookie_value = cookie_value.strip()
        pair_key = (cookie_name.lower(), cookie_value)

        if pair_key in seen_pairs:
            continue

        seen_pairs.add(pair_key)
        cookie_pairs.append((cookie_name, cookie_value))

    return cookie_pairs


def _detect_client_config_exposure(body):
    lower_body = str(body or "").lower()

    for marker in CONFIG_CONTAINER_MARKERS:
        index = lower_body.find(marker)
        if index == -1:
            continue

        snippet = lower_body[max(0, index - 200): index + 4000]
        found_keys = [key for key in CONFIG_KEY_MARKERS if key in snippet]
        found_services = [key for key in CONFIG_SERVICE_MARKERS if key in snippet]
        service_match = SERVICE_URL_RE.search(snippet)

        if found_keys and (found_services or service_match):
            summary_parts = list(dict.fromkeys(found_keys[:2] + found_services[:2]))
            if service_match:
                summary_parts.append(service_match.group(0))
            return marker, summary_parts

    return None, []


class PassiveStage:

    def __init__(self, mode="quick"):
        self.mode = mode.lower()

    # ---------------------------------------------------------
    # Context Detection
    # ---------------------------------------------------------
    def detect_xss_context(self, marker, body):
        lower_body = (body or "").lower()
        lower_marker = (marker or "").lower()

        if not lower_body or not lower_marker:
            return {
                "context": None,
                "contexts": [],
                "escaped": False,
                "ambiguous": False
            }

        indices = []
        start = 0

        while True:
            index = lower_body.find(lower_marker, start)
            if index == -1:
                break

            indices.append(index)
            start = index + len(lower_marker)

        if not indices:
            return {
                "context": None,
                "contexts": [],
                "escaped": False,
                "ambiguous": False
            }

        contexts = []
        escaped = False

        for index in indices:
            snippet = lower_body[max(0, index - 200): index + 200]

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

        unique_contexts = list(dict.fromkeys(contexts))

        if "script" in unique_contexts:
            final_context = "script"
        elif "attribute" in unique_contexts:
            final_context = "attribute"
        elif "html" in unique_contexts:
            final_context = "html"
        else:
            final_context = unique_contexts[0]

        return {
            "context": final_context,
            "contexts": unique_contexts,
            "escaped": escaped,
            "ambiguous": len(unique_contexts) > 1
        }

    # ---------------------------------------------------------
    # Execute
    # ---------------------------------------------------------
    def execute(self, target, profile, request_engine):

        findings = []

        parsed = urlparse(target)
        params = parse_qs(parsed.query)

        # ---------------------------------------------------------
        # BASELINE REQUEST (SAFE ADDITIVE BLOCK)
        # Used for WAF fingerprinting
        # ---------------------------------------------------------

        try:

            parsed_url = urlparse(target)

            # strip query for baseline request
            clean_target = urlunparse(parsed_url._replace(query=""))

            baseline_response = request_engine.get(clean_target)
            log_info(f"[DEBUG JWT] target={target}")
            log_info(f"[DEBUG JWT] baseline_response_type={type(baseline_response).__name__}")
            log_info(f"[DEBUG JWT] baseline_response_keys={list((baseline_response or {}).keys())}")
            log_info(f"[DEBUG JWT] raw_set_cookie_field={repr((baseline_response or {}).get('set_cookie'))[:500]}")
            log_info(f"[DEBUG JWT] header_keys={list((((baseline_response or {}).get('headers')) or {}).keys())}")

            if baseline_response:

                headers = baseline_response.get("headers", {})
                body = baseline_response.get("body", "")
                if not hasattr(profile, "_passive_global_keys"):
                    profile._passive_global_keys = set()

                try:
                    if not hasattr(profile, "_baseline_responses_by_url"):
                        profile._baseline_responses_by_url = {}

                    profile._baseline_responses_by_url[target] = {
                        "status_code": baseline_response.get("status_code"),
                        "headers": dict(headers or {}),
                        "body": str(body or ""),
                        "url": baseline_response.get("url") or target
                    }
                except Exception:
                    pass

                waf = WAFDetector.detect(headers, body)

                if waf:

                    log_info(f"[WAF] Detected: {waf}")

                    # store in scan profile so ActiveStage can adapt
                    try:
                        profile.detected_waf = waf
                    except Exception:
                        pass

                seen_cookie_names = set()
                cookie_pairs = _extract_set_cookie_pairs(baseline_response)
                log_info(f"[DEBUG JWT] extracted_cookie_pairs_count={len(cookie_pairs)}")

                for cookie_name, cookie_value in cookie_pairs:
                    jwt_key = ("unsigned_jwt_cookie_exposed", cookie_name.lower())
                    log_info(
                        f"[DEBUG JWT] cookie_name={cookie_name} "
                        f"parts={len(str(cookie_value).split('.'))} "
                        f"dedup_seen={cookie_name in seen_cookie_names} "
                        f"global_seen={jwt_key in profile._passive_global_keys}"
                    )

                    if cookie_name in seen_cookie_names or jwt_key in profile._passive_global_keys:
                        continue

                    header_payload = try_decode_jwt_header(cookie_value)
                    log_info(f"[DEBUG JWT] decoded_header for {cookie_name} => {header_payload}")

                    if not header_payload:
                        continue

                    alg_value = str(header_payload.get("alg") or "").strip().lower()
                    log_info(f"[DEBUG JWT] alg_value for {cookie_name} => {alg_value}")

                    if alg_value != "none":
                        continue

                    seen_cookie_names.add(cookie_name)
                    base = get_base_score("medium")
                    confidence = 0.85
                    risk = calculate_risk(base, confidence)

                    finding = validate_finding(Finding(
                        vuln_type="unsigned_jwt_cookie_exposed",
                        severity="medium",
                        parameter=cookie_name,
                        url=target,
                        confidence=confidence,
                        risk_score=risk,
                        evidence=(
                            f"{cookie_name} JWT-like cookie uses alg={alg_value}; "
                            f"manual validation required"
                        )
                    ))
                    log_info(f"[DEBUG JWT] validate_finding result for {cookie_name} => {finding}")

                    if finding is not None:
                        findings.append(finding)
                        profile._passive_global_keys.add(jwt_key)
                        log_info(f"[DEBUG JWT] EMITTED unsigned_jwt_cookie_exposed for {cookie_name}")
                    else:
                        log_info(f"[DEBUG JWT] DROPPED unsigned_jwt_cookie_exposed for {cookie_name}")

                config_marker, config_signals = _detect_client_config_exposure(body)
                config_key = ("client_config_exposure", config_marker or "config")
                config_already_emitted = any(
                    key[0] == "client_config_exposure"
                    for key in profile._passive_global_keys
                    if isinstance(key, tuple) and key
                )

                if (
                    config_marker
                    and config_signals
                    and config_key not in profile._passive_global_keys
                    and not config_already_emitted
                ):
                    base = get_base_score("low")
                    confidence = 0.8
                    risk = calculate_risk(base, confidence)

                    finding = validate_finding(Finding(
                        vuln_type="client_config_exposure",
                        severity="low",
                        parameter=config_marker,
                        url=_prefer_human_endpoint(
                            [baseline_response.get("url"), target],
                            target
                        ),
                        confidence=confidence,
                        risk_score=risk,
                        evidence=(
                            f"Client-side config exposes service topology and identifiers "
                            f"({', '.join(config_signals[:4])}); review trust boundaries and key scope"
                        )
                    ))
                    if finding is not None:
                        findings.append(finding)
                        profile._passive_global_keys.add(config_key)

        except Exception:
            pass

        # If URL has no parameters, passive stage stops here
        if not params:
            return findings

        for param in params.keys():

            marker = "XSS" + uuid.uuid4().hex[:6]
            payload = marker

            test_params = params.copy()
            test_params[param] = payload

            test_url = urlunparse(parsed._replace(
                query=urlencode(test_params, doseq=True)
            ))

            try:
                response = request_engine.get(test_url)
            except Exception:
                continue

            body = response.get("body", "")

            # =====================================================
            # JS ENDPOINT DISCOVERY (ADDITIVE - SAFE)
            # =====================================================

            try:

                endpoints = JSEndpointExtractor.extract(body, target)

                if endpoints:

                    log_info(f"[Passive] JS endpoints discovered: {len(endpoints)}")

                    if not hasattr(PassiveStage, "_endpoint_cache"):
                        PassiveStage._endpoint_cache = set()

                    for ep in endpoints:
                        PassiveStage._endpoint_cache.add(ep)

            except Exception:
                pass

            # =====================================================

            forms = []

            try:

                forms = FormParser.extract_forms(body, target)

                for form in forms:

                    findings.append({
                        "type": "form_discovered",
                        "url": form["action"],
                        "method": form["method"],
                        "params": form["params"]
                    })

            except Exception:
                pass

            if marker not in body:
                continue

            context_info = self.detect_xss_context(marker, body)
            aligned_context = context_info.get("context")

            if not aligned_context:
                continue

            reflection_context = aligned_context

            if (
                context_info.get("ambiguous") and
                aligned_context in {"html", "comment"}
            ):
                reflection_context = "unknown"

            log_info(
                f"[Passive] Reflected input detected: param={param} "
                f"context={reflection_context} aligned={aligned_context} "
                f"escaped={int(bool(context_info.get('escaped')))}"
            )

            # PassiveStage should record reflection signals only.
            # Do not emit a final finding here; ActiveStage must validate exploitability.
            try:
                if not hasattr(profile, "passive_reflections"):
                    profile.passive_reflections = []

                if not hasattr(profile, "_passive_reflection_keys"):
                    profile._passive_reflection_keys = set()

                reflection_key = (
                    param,
                    test_url,
                    reflection_context,
                    aligned_context,
                    int(bool(context_info.get("escaped")))
                )

                if reflection_key not in profile._passive_reflection_keys:
                    profile._passive_reflection_keys.add(reflection_key)
                    profile.passive_reflections.append({
                        "parameter": param,
                        "url": test_url,
                        "context": reflection_context,
                        "aligned_context": aligned_context,
                        "contexts": context_info.get("contexts", []),
                        "escaped": bool(context_info.get("escaped")),
                        "ambiguous": bool(context_info.get("ambiguous"))
                    })
            except Exception:
                pass

            continue

        # ---------------------------------------------------------
        # Deep Mode Aggressive
        # ---------------------------------------------------------

        # Passive stage should not promote reflection into confirmed XSS.
        # Real XSS validation belongs to ActiveStage.
        return findings
