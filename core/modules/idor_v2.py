from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from core.logger import log_info


class IDORv2Module:

    def __init__(self, request_engine):
        self.engine = request_engine

    # 🔥 Add this wrapper (important)
    def detect(self, url):
        return self.run(url)

    def _inject(self, url, param, new_value):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if param not in params:
            return None

        params[param] = [str(new_value)]
        new_query = urlencode(params, doseq=True)

        return urlunparse(parsed._replace(query=new_query))

    def _significant_difference(self, body1, body2):
        if not body1 or not body2:
            return False

        length_diff = abs(len(body1) - len(body2))

        if length_diff > 50 and length_diff > (len(body1) * 0.1):
            return True

        return False

    def run(self, url):
        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        baseline = self.engine.get(url)
        if not baseline or baseline.get("status_code") != 200:
            return findings

        baseline_body = baseline.get("body", "")

        for param, values in params.items():
            original_value = values[0]

            if not original_value.isdigit():
                continue

            test_ids = [
                int(original_value) + 1,
                int(original_value) + 2
            ]

            for test_id in test_ids:

                injected = self._inject(url, param, test_id)
                if not injected:
                    continue

                response = self.engine.get(injected)

                if not response:
                    continue

                if response.get("status_code") == 200:
                    new_body = response.get("body", "")

                    if self._significant_difference(baseline_body, new_body):

                        findings.append({
                            "type": "idor_horizontal_access",
                            "severity": "high",
                            "parameter": param,
                            "url": injected,
                            "confidence": 0.85
                        })

                        log_info(f"[IDORv2] Possible horizontal access at {injected}")
                        break

        return findings