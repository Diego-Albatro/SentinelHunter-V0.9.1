from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk

DIR_LISTING_SIGS = [
    "<title>Index of /",
    "Parent Directory",
    "Directory listing for",
]

class DirectoryListingModule:
    def __init__(self, request_engine):
        self.request_engine = request_engine

    def detect(self, target):
        findings = []
        resp = self.request_engine.get(target)
        if not resp:
            return findings

        body = (resp.get("body") or "").lower()
        if any(sig.lower() in body for sig in DIR_LISTING_SIGS):
            base = get_base_score("medium")
            conf = 0.9
            risk = calculate_risk(base, conf)

            findings.append(validate_finding(Finding(
                vuln_type="directory_listing",
                severity="medium",
                parameter="N/A",
                url=target,
                confidence=conf,
                risk_score=risk
            )))
        return findings