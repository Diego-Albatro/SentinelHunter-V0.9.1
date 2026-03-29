# core/modules/cors_module.py

from urllib.parse import urlparse
from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class CORSModule:

    def __init__(self, request_engine):
        self.request_engine = request_engine

    # ---------------------------------------------------------
    # Send request with custom Origin header
    # ---------------------------------------------------------

    def _request_with_origin(self, url, origin):

        headers = {
            "Origin": origin
        }

        return self.request_engine.get(
            url,
            headers=headers,
            allow_redirects=False
        )

    # ---------------------------------------------------------
    # Extract relevant CORS headers safely
    # ---------------------------------------------------------

    def _extract_headers(self, response):

        headers = {k.lower(): v for k, v in response.get("headers", {}).items()}

        return (
            headers.get("access-control-allow-origin"),
            headers.get("access-control-allow-credentials"),
            headers.get("access-control-expose-headers")
        )

    # ---------------------------------------------------------
    # MAIN DETECT LOGIC
    # ---------------------------------------------------------

    def detect(self, url):

        findings = []

        baseline = self.request_engine.get(url)

        if not baseline:
            return findings

        # Only test successful content responses
        if baseline.get("status_code") not in [200, 204]:
            return findings

        parsed = urlparse(url)
        real_origin = f"{parsed.scheme}://{parsed.netloc}"

        test_origins = [
            "https://evil.com",
            "null",
            f"https://sub.{parsed.netloc}"
        ]

        for origin in test_origins:

            response = self._request_with_origin(url, origin)

            if not response:
                continue

            acao, acac, expose = self._extract_headers(response)

            if not acao:
                continue

            # -------------------------------------------------
            # CRITICAL: Wildcard + Credentials
            # -------------------------------------------------
            if acao == "*" and acac == "true":

                base = get_base_score("critical")
                conf = 0.95
                risk = calculate_risk(base, conf)

                findings.append(validate_finding(Finding(
                    vuln_type="cors_wildcard_with_credentials",
                    severity="critical",
                    parameter="Origin",
                    url=url,
                    confidence=conf,
                    risk_score=risk,
                    payload=origin,
                    evidence="Access-Control-Allow-Origin=* with Access-Control-Allow-Credentials=true"
                )))
                continue

            # -------------------------------------------------
            # HIGH: Arbitrary Origin Reflection
            # -------------------------------------------------
            if acao == origin and origin not in [real_origin]:

                # Extra safety: require credentials allowed
                if acac == "true":

                    base = get_base_score("high")
                    conf = 0.90
                    risk = calculate_risk(base, conf)

                    findings.append(validate_finding(Finding(
                        vuln_type="cors_arbitrary_origin_with_credentials",
                        severity="high",
                        parameter="Origin",
                        url=url,
                        confidence=conf,
                        risk_score=risk,
                        payload=origin,
                        evidence=f"Access-Control-Allow-Origin reflected {origin} with credentials enabled"
                    )))
                else:
                    base = get_base_score("medium")
                    conf = 0.75
                    risk = calculate_risk(base, conf)

                    findings.append(validate_finding(Finding(
                        vuln_type="cors_origin_reflection_no_credentials",
                        severity="medium",
                        parameter="Origin",
                        url=url,
                        confidence=conf,
                        risk_score=risk,
                        payload=origin,
                        evidence=f"Access-Control-Allow-Origin reflected {origin} without credentials"
                    )))

                continue

            # -------------------------------------------------
            # MEDIUM: Null Origin Allowed
            # -------------------------------------------------
            if origin == "null" and acao == "null":

                base = get_base_score("medium")
                conf = 0.80
                risk = calculate_risk(base, conf)

                findings.append(validate_finding(Finding(
                    vuln_type="cors_null_origin_allowed",
                    severity="medium",
                    parameter="Origin",
                    url=url,
                    confidence=conf,
                    risk_score=risk,
                    payload=origin,
                    evidence="Access-Control-Allow-Origin returned null for Origin: null"
                )))

        return findings
