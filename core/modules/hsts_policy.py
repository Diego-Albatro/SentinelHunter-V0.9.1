from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class HSTSModule:
    """
    Checks Strict-Transport-Security presence and quality:
    - missing header
    - malformed max-age
    - max-age too low
    - missing includeSubDomains (recommended)
    - missing preload (recommended)
    """

    def __init__(self, request_engine, min_max_age_days=180):
        self.request_engine = request_engine
        self.min_max_age = int(min_max_age_days * 24 * 60 * 60)

    def detect(self, target):
        findings = []

        resp = self.request_engine.get(target)
        if not resp:
            return findings

        headers = resp.get("headers", {})

        hsts = None
        for k, v in headers.items():
            if str(k).lower() == "strict-transport-security":
                hsts = v
                break

        if not hsts:
            base = get_base_score("medium")
            conf = 0.95
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="hsts_missing",
                severity="medium",
                parameter="Strict-Transport-Security",
                url=target,
                confidence=conf,
                risk_score=risk
            )))
            return findings

        hsts_l = str(hsts).lower()

        # Parse max-age
        max_age = None
        try:
            parts = [p.strip() for p in hsts_l.split(";")]
            for p in parts:
                if p.startswith("max-age="):
                    max_age = int(p.split("=", 1)[1].strip())
                    break
        except Exception:
            max_age = None

        if max_age is None:
            base = get_base_score("medium")
            conf = 0.9
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="hsts_malformed",
                severity="medium",
                parameter="max-age",
                url=target,
                confidence=conf,
                risk_score=risk
            )))
            return findings

        # max-age too low
        if max_age < self.min_max_age:
            base = get_base_score("medium")
            conf = 0.9
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="hsts_max_age_too_low",
                severity="medium",
                parameter=f"max-age={max_age}",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        # includeSubDomains missing (recommendation)
        if "includesubdomains" not in hsts_l:
            base = get_base_score("low")
            conf = 0.85
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="hsts_missing_include_subdomains",
                severity="low",
                parameter="includeSubDomains",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        # preload missing (recommendation)
        if "preload" not in hsts_l:
            base = get_base_score("low")
            conf = 0.85
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="hsts_missing_preload",
                severity="low",
                parameter="preload",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        return findings