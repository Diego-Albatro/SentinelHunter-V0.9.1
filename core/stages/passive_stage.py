import uuid
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk
from core.form_parser import FormParser
from core.js_endpoint_extractor import JSEndpointExtractor
from core.logger import log_info
from core.waf_detector import WAFDetector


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

            baseline_response = request_engine.get(target)

            if baseline_response:

                headers = baseline_response.get("headers", {})
                body = baseline_response.get("body", "")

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
