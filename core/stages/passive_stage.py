import uuid
import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk
from core.form_parser import FormParser
from core.js_endpoint_extractor import JSEndpointExtractor
from core.logger import log_info


class PassiveStage:

    def __init__(self, mode="quick"):
        self.mode = mode.lower()

    # ---------------------------------------------------------
    # Context Detection
    # ---------------------------------------------------------
    def detect_xss_context(self, marker, body):

        contexts = []

        if re.search(rf">{marker}<", body):
            contexts.append("html")

        if re.search(rf"=['\"]?{marker}['\"]?", body):
            contexts.append("attribute")

        if re.search(rf"<script[^>]*>.*{marker}.*</script>", body, re.DOTALL):
            contexts.append("script")

        if re.search(rf"var\s+\w+\s*=\s*['\"]{marker}['\"]", body):
            contexts.append("js_string")

        return contexts


    # ---------------------------------------------------------
    # Execute
    # ---------------------------------------------------------
    def execute(self, target, profile, request_engine):

        findings = []

        parsed = urlparse(target)
        params = parse_qs(parsed.query)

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

                print("→ Requesting:", test_url)

                response = request_engine.get(test_url)

                print("← Response received")

            except Exception:
                continue

            body = response.get("body", "")

            # =====================================================
            # JS ENDPOINT DISCOVERY (ADDITIVE - SAFE)
            # =====================================================
            try:

                endpoints = JSEndpointExtractor.extract(body)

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

            # FIXED argument order
            contexts = self.detect_xss_context(marker, body)

            if not contexts:
                continue

            if "script" in contexts:
                confidence = 0.95
            elif "attribute" in contexts:
                confidence = 0.85
            elif "html" in contexts:
                confidence = 0.75
            else:
                confidence = 0.7

            base_score = get_base_score("xss")
            risk_score = calculate_risk(base_score, confidence)

            findings.append(validate_finding(Finding(
                vuln_type="xss",
                severity="high",
                parameter=param,
                url=test_url,
                confidence=confidence,
                risk_score=risk_score
            )))

            return findings

        # Deep Mode Aggressive
        if self.mode == "deep":

            aggressive_payloads = [
                '"><script>alert(1)</script>',
                '<img src=x onerror=alert(1)>',
                '<svg onload=alert(1)>'
            ]

            for payload in aggressive_payloads:

                test_params = params.copy()
                test_params[param] = payload

                test_url = urlunparse(parsed._replace(
                    query=urlencode(test_params, doseq=True)
                ))

                response = request_engine.get(test_url)
                body = response.get("body", "")

                if payload in body:

                    confidence = 0.9
                    base_score = get_base_score("xss")
                    risk_score = calculate_risk(base_score, confidence)

                    findings.append(validate_finding(Finding(
                        vuln_type="xss",
                        severity="high",
                        parameter=param,
                        url=test_url,
                        confidence=confidence,
                        risk_score=risk_score
                    )))
                    break

        return findings