from urllib.parse import urlparse, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class HTTPSEnforcementModule:

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def _to_http(self, url: str) -> str:
        p = urlparse(url)
        if not p.scheme:
            p = p._replace(scheme="http")
        else:
            p = p._replace(scheme="http")
        return urlunparse(p)

    def _to_https(self, url: str) -> str:
        p = urlparse(url)
        if not p.scheme:
            p = p._replace(scheme="https")
        else:
            p = p._replace(scheme="https")
        return urlunparse(p)

    def detect(self, target):
        findings = []

        http_url = self._to_http(target)
        https_url = self._to_https(target)

        # Request HTTP without following redirects so we can inspect Location/status
        http_resp = self.request_engine.send("GET", http_url, allow_redirects=False)

        # If HTTP is totally unreachable, nothing to report here
        if not http_resp or http_resp.get("status_code") is None:
            return findings

        status = http_resp.get("status_code")
        headers = http_resp.get("headers", {}) or {}

        location = None
        for k, v in headers.items():
            if str(k).lower() == "location":
                location = v
                break

        # If it redirects, verify it redirects to HTTPS
        if status in (301, 302, 303, 307, 308) and location:
            loc = str(location).strip()
            if loc.lower().startswith("http://"):
                # Redirect stays on HTTP (bad)
                base = get_base_score("medium")
                conf = 0.9
                risk = calculate_risk(base, conf)
                findings.append(validate_finding(Finding(
                    vuln_type="http_redirects_to_http",
                    severity="medium",
                    parameter=f"Location: {loc}",
                    url=http_url,
                    confidence=conf,
                    risk_score=risk
                )))
            elif not loc.lower().startswith("https://"):
                # Redirect is relative or odd scheme; treat as informational
                base = get_base_score("low")
                conf = 0.75
                risk = calculate_risk(base, conf)
                findings.append(validate_finding(Finding(
                    vuln_type="http_redirect_non_https_unclear",
                    severity="low",
                    parameter=f"Location: {loc}",
                    url=http_url,
                    confidence=conf,
                    risk_score=risk
                )))
            # else: good redirect to https
            return findings

        # No redirect to HTTPS: check if HTTPS is available
        https_resp = self.request_engine.send("GET", https_url, allow_redirects=True)
        https_ok = bool(https_resp and https_resp.get("status_code"))

        if https_ok:
            # HTTPS exists but HTTP doesn't redirect -> issue
            base = get_base_score("medium")
            conf = 0.9
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="http_not_redirecting_to_https",
                severity="medium",
                parameter=f"HTTP status={status}",
                url=http_url,
                confidence=conf,
                risk_score=risk
            )))
        else:
            # HTTPS not reachable (informational)
            base = get_base_score("low")
            conf = 0.7
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="https_unreachable",
                severity="low",
                parameter="HTTPS request failed",
                url=https_url,
                confidence=conf,
                risk_score=risk
            )))

        return findings