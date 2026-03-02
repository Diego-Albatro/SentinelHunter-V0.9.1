# core/modules/idor_module.py

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class IDORModule:

    def __init__(self, request_engine):
        self.request_engine = request_engine

    # ---------------------------------------------------------
    # Inject modified param value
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
    # Response similarity check
    # ---------------------------------------------------------

    def _significant_difference(self, baseline, response):

        if not baseline or not response:
            return False

        if baseline.get("status_code") != 200:
            return False

        if response.get("status_code") != 200:
            return False

        base_body = baseline.get("body", "")
        new_body = response.get("body", "")

        length_diff = abs(len(base_body) - len(new_body))

        if length_diff > 100 and length_diff > (len(base_body) * 0.15):
            return True

        return False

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

            # -------------------------
            # Numeric ID detection
            # -------------------------
            if original.isdigit():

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

                    if self._significant_difference(baseline, response):

                        base = get_base_score("high")
                        conf = 0.80
                        risk = calculate_risk(base, conf)

                        findings.append(validate_finding(Finding(
                            vuln_type="idor_numeric_object_exposure",
                            severity="high",
                            parameter=param,
                            url=injected,
                            confidence=conf,
                            risk_score=risk
                        )))

                        break

            # -------------------------
            # UUID detection
            # -------------------------
            uuid_pattern = re.compile(
                r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
                re.IGNORECASE
            )

            if uuid_pattern.match(original):

                # Modify last digit safely
                modified = original[:-1] + (
                    "0" if original[-1] != "0" else "1"
                )

                injected = self._inject(url, param, modified)

                if injected:
                    response = self.request_engine.get(injected)

                    if self._significant_difference(baseline, response):

                        base = get_base_score("high")
                        conf = 0.75
                        risk = calculate_risk(base, conf)

                        findings.append(validate_finding(Finding(
                            vuln_type="idor_uuid_object_exposure",
                            severity="high",
                            parameter=param,
                            url=injected,
                            confidence=conf,
                            risk_score=risk
                        )))

        return findings