# core/modules/idor_cookie_module.py

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class IDORCookieModule:

    def __init__(self, request_engine):
        self.request_engine = request_engine

    # ---------------------------------------------------------
    # Inject parameter safely
    # ---------------------------------------------------------

    def _inject(self, url, param, value):

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if param not in params:
            return None

        params[param] = [value]
        new_query = urlencode(params, doseq=True)

        return urlunparse(parsed._replace(query=new_query))

    # ---------------------------------------------------------
    # Similarity check
    # ---------------------------------------------------------

    def _difference_score(self, baseline, response):

        if not baseline or not response:
            return 0

        if baseline.get("status_code") != 200:
            return 0

        if response.get("status_code") != 200:
            return 0

        base_body = baseline.get("body", "")
        new_body = response.get("body", "")

        if not base_body or not new_body:
            return 0

        length_diff = abs(len(base_body) - len(new_body))

        ratio = length_diff / max(len(base_body), 1)

        return ratio

    # ---------------------------------------------------------
    # MAIN DETECT
    # ---------------------------------------------------------

    def detect(self, url):

        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        baseline = self.request_engine.get(url)

        if not baseline:
            return findings

        for param, values in params.items():

            original = values[0]

            if not original.isdigit():
                continue

            original_int = int(original)

            test_values = [
                str(original_int + 1),
                str(original_int - 1)
            ]

            for test_val in test_values:

                injected = self._inject(url, param, test_val)
                if not injected:
                    continue

                response = self.request_engine.get(injected)
                print("Baseline length:", len(baseline.get("body", "")))
                print("Test length:", len(response.get("body", "")))
                print("Status:", response.get("status_code"))


                diff_ratio = self._difference_score(baseline, response)

                # Require meaningful difference
                if diff_ratio > 0.20:

                    base = get_base_score("high")
                    conf = 0.85
                    risk = calculate_risk(base, conf)

                    findings.append(validate_finding(Finding(
                        vuln_type="idor_cookie_authenticated_object_access",
                        severity="high",
                        parameter=param,
                        url=injected,
                        confidence=conf,
                        risk_score=risk
                    )))

                    break

        return findings