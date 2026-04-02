from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class SecurityHeadersModule:

    REQUIRED_HEADERS = [
        ("x-frame-options", "X-Frame-Options", "medium"),
        ("x-content-type-options", "X-Content-Type-Options", "medium"),
        ("referrer-policy", "Referrer-Policy", "low"),
        ("permissions-policy", "Permissions-Policy", "low"),
    ]

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def detect(self, target, baseline_response=None):
        findings = []

        response = baseline_response or self.request_engine.get(target)
        if not response:
            return findings

        headers = {
            k.lower(): v for k, v in response.get("headers", {}).items()
        }

        for header_key, header_name, severity in self.REQUIRED_HEADERS:

            if header_key not in headers:

                base = get_base_score(severity)
                confidence = 0.95
                risk = calculate_risk(base, confidence)

                finding = validate_finding(Finding(
                    vuln_type="missing_security_header",
                    severity=severity,
                    parameter=header_name,
                    url=target,
                    confidence=confidence,
                    risk_score=risk,
                    evidence=f"{header_name} header absent from baseline response"
                ))

                findings.append(finding)

        return findings
