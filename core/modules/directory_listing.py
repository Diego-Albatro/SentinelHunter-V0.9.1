from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class DirectoryListingModule:

    SIGNATURES = [
        "<title>index of /",
        "parent directory",
        "directory listing for",
        "<h1>index of"
    ]

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def detect(self, target):
        findings = []

        response = self.request_engine.get(target)
        if not response:
            return findings

        body = (response.get("body") or "").lower()

        for sig in self.SIGNATURES:
            if sig in body:

                base = get_base_score("medium")
                confidence = 0.9
                risk = calculate_risk(base, confidence)

                findings.append(validate_finding(Finding(
                    vuln_type="directory_listing_enabled",
                    severity="medium",
                    parameter="N/A",
                    url=target,
                    confidence=confidence,
                    risk_score=risk
                )))

                break

        return findings