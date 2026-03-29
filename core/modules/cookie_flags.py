from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class CookieFlagsModule:

    REQUIRED_FLAGS = ["secure", "httponly"]

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def detect(self, target):
        findings = []

        response = self.request_engine.get(target)
        if not response:
            return findings

        headers = response.get("headers", {})
        set_cookie_headers = []

        # NEW (ADDITIVE): Prefer explicit multi-cookie list if RequestEngine provides it
        sc = response.get("set_cookie")
        if isinstance(sc, list) and sc:
            set_cookie_headers.extend(sc)

        # Original logic (fallback)
        if not set_cookie_headers:
            for k, v in headers.items():
                if k.lower() == "set-cookie":
                    set_cookie_headers.append(v)

        if not set_cookie_headers:
            return findings

        for cookie_header in set_cookie_headers:

            cookie_text = str(cookie_header)
            lower_cookie = str(cookie_header).lower()
            cookie_name = cookie_text.split("=", 1)[0].strip() or "cookie"

            for flag in self.REQUIRED_FLAGS:
                if flag not in lower_cookie:

                    base = get_base_score("medium")
                    confidence = 0.9
                    risk = calculate_risk(base, confidence)

                    findings.append(validate_finding(Finding(
                        vuln_type="missing_cookie_flag",
                        severity="medium",
                        parameter=flag.upper(),
                        url=target,
                        confidence=confidence,
                        risk_score=risk,
                        evidence=f"{cookie_name} missing {flag}"
                    )))

        return findings
