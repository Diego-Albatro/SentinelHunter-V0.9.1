from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class SecurityHeadersModule:

    REQUIRED_HEADERS = {
        "content-security-policy": "Content-Security-Policy",
        "strict-transport-security": "Strict-Transport-Security",
        "x-frame-options": "X-Frame-Options",
        "x-content-type-options": "X-Content-Type-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy",
    }

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def detect(self, target):
        findings = []

        response = self.request_engine.get(target)
        if not response:
            return findings

        headers = {
            k.lower(): v for k, v in response.get("headers", {}).items()
        }

        for header_key, header_name in self.REQUIRED_HEADERS.items():

            if header_key not in headers:

                base = get_base_score("medium")
                confidence = 0.95
                risk = calculate_risk(base, confidence)

                finding = validate_finding(Finding(
                    vuln_type="missing_security_header",
                    severity="medium",
                    parameter=header_name,
                    url=target,
                    confidence=confidence,
                    risk_score=risk
                ))

                findings.append(finding)

        return findings