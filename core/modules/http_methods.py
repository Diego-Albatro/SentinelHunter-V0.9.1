from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class HTTPMethodsModule:

    DANGEROUS_METHODS = ["PUT", "DELETE", "TRACE", "CONNECT"]

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def detect(self, target):
        findings = []

        response = self.request_engine.send("OPTIONS", target)

        if not response:
            return findings

        headers = response.get("headers", {})
        allow_header = headers.get("Allow") or headers.get("allow")

        if not allow_header:
            return findings

        allowed_methods = [m.strip().upper() for m in allow_header.split(",")]

        for method in self.DANGEROUS_METHODS:
            if method in allowed_methods:

                base = get_base_score("medium")
                confidence = 0.9
                risk = calculate_risk(base, confidence)

                finding = validate_finding(Finding(
                    vuln_type="dangerous_http_method_enabled",
                    severity="medium",
                    parameter=method,
                    url=target,
                    confidence=confidence,
                    risk_score=risk
                ))

                findings.append(finding)

        return findings