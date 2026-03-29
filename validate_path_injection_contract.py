"""
Deterministic contract validator for ActiveStage path injection handling.

Verifies:
- weak signals like generic 5xx + syntax text do not create path_injection
- strong file disclosure evidence still creates path_injection
"""

from types import SimpleNamespace
from urllib.parse import urlparse

from core.stages.active_stage import ActiveStage


TARGET = "https://example.test/app/profile?id=1"


class DummyCookies(list):
    def set(self, name, value, domain=None):
        pass

    def clear(self):
        pass


class DummyProfile:
    detected_waf = None

    def allow_boolean_cluster(self):
        return False

    def allow_ssti(self):
        return False


class DummyEngine:
    def __init__(self, scenario):
        self.scenario = scenario
        self.timeout = 5
        self.retries = 0
        self.requests_per_second = 5
        self.verify_ssl = False
        self.session = SimpleNamespace(headers={}, cookies=DummyCookies())

    def get(self, url, use_cache=False, allow_redirects=True):
        path = urlparse(url).path

        if self.scenario == "negative":
            if path.endswith("'") or path.endswith("%27"):
                return {
                    "status_code": 500,
                    "body": "syntax error",
                    "headers": {"Content-Type": "text/html"},
                    "set_cookie": [],
                    "url": url,
                }

        if self.scenario == "positive":
            if "../../etc/passwd" in path:
                return {
                    "status_code": 200,
                    "body": "root:x:0:0:/root:/bin/bash",
                    "headers": {"Content-Type": "text/plain"},
                    "set_cookie": [],
                    "url": url,
                }

        return {
            "status_code": 200,
            "body": "<html><body>ok</body></html>",
            "headers": {"Content-Type": "text/html"},
            "set_cookie": [],
            "url": url,
        }

    def post(self, url, **kwargs):
        return {
            "status_code": 200,
            "body": "<html><body>ok</body></html>",
            "headers": {"Content-Type": "text/html"},
            "set_cookie": [],
            "url": url,
        }

    def clone(self):
        cloned = DummyEngine(self.scenario)
        cloned.timeout = self.timeout
        cloned.retries = self.retries
        cloned.requests_per_second = self.requests_per_second
        cloned.verify_ssl = self.verify_ssl
        cloned.session.headers.update(dict(self.session.headers))
        return cloned

    def update_headers(self, headers):
        self.session.headers.update(headers)

    def set_cookie(self, name, value, domain=None):
        pass


def run_case(scenario):
    findings = ActiveStage(
        attacker_host="test.loopteck.com",
        mode="balanced",
    ).execute(
        TARGET,
        DummyProfile(),
        DummyEngine(scenario),
    )

    return [f for f in findings if getattr(f, "vuln_type", None) == "path_injection"]


def main():
    print("[*] Validating path_injection contract...")

    negative_findings = run_case("negative")
    print(f"[*] Negative case findings: {len(negative_findings)}")
    assert not negative_findings, (
        "Generic 5xx/syntax responses must not produce path_injection"
    )

    positive_findings = run_case("positive")
    print(f"[*] Positive case findings: {len(positive_findings)}")
    assert positive_findings, (
        "Strong file disclosure evidence must still produce path_injection"
    )

    finding = positive_findings[0]
    assert getattr(finding, "payload", None) == "../../etc/passwd", (
        "Positive case must preserve the triggering payload"
    )
    assert getattr(finding, "evidence", None) == "file disclosure indicator: root:x:", (
        "Positive case must preserve concrete disclosure evidence"
    )

    print(f"[*] Positive payload: {finding.payload}")
    print(f"[*] Positive evidence: {finding.evidence}")
    print("[+] path_injection contract OK")


if __name__ == "__main__":
    main()
