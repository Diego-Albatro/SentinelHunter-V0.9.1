from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, quote

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk
from core.logger import log_info


class OpenRedirectModule:

    REDIRECT_PARAMS = [
        "redirect",
        "url",
        "next",
        "return",
        "dest",
        "destination",
        "callback",
        "continue"
    ]

    # Use a unique host so we can reliably match it
    TEST_HOST = "evil.example"
    TEST_PAYLOAD = f"https://{TEST_HOST}"

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.client_side_signals = []

    def _inject_param(self, url, param, value):
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        query[param] = [value]  # keep parse_qs semantics

        new_query = urlencode(query, doseq=True)

        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment
        ))

    def _location_points_external(self, location):
        if not location:
            return False

        loc = str(location).strip()
        low = loc.lower()

        # Absolute URL
        if low.startswith("http://") or low.startswith("https://"):
            try:
                host = urlparse(low).netloc.lower()
            except Exception:
                return False
            return self.TEST_HOST in host

        # Scheme-relative URL: //evil.example
        if low.startswith("//"):
            try:
                host = urlparse("http:" + low).netloc.lower()
            except Exception:
                return False
            return self.TEST_HOST in host

        return False

    def _body_has_client_redirect(self, body):
        if not body:
            return False

        b = body.lower()

        # meta refresh redirect
        if "http-equiv" in b and "refresh" in b and self.TEST_HOST in b:
            return True

        # basic JS redirects
        js_markers = [
            "window.location",
            "document.location",
            "location.href",
            "location=",
        ]
        if any(m in b for m in js_markers) and self.TEST_HOST in b:
            return True

        return False

    def detect(self, target):
        findings = []
        self.client_side_signals = []

        parsed = urlparse(target)

        # If no query, try adding parameters
        base_url = target
        if not parsed.query:
            base_url = target + ("&" if "?" in target else "?")

        # Payload set (real-world bypasses)
        payloads = [
            self.TEST_PAYLOAD,                 # https://evil.example
            f"http://{self.TEST_HOST}",        # http://evil.example
            f"//{self.TEST_HOST}",             # //evil.example
            f"///{self.TEST_HOST}",            # ///evil.example
            f"https:{quote('//' + self.TEST_HOST)}",  # https:%2f%2fevil.example
        ]

        for param in self.REDIRECT_PARAMS:
            for payload in payloads:

                if parsed.query:
                    test_url = self._inject_param(target, param, payload)
                else:
                    test_url = base_url + f"{param}={quote(payload, safe='')}"

                response = self.request_engine.get(
                    test_url,
                    allow_redirects=False
                )

                if not response:
                    continue

                status = response.get("status_code") or 0
                headers = response.get("headers", {}) or {}
                body = response.get("body", "") or ""

                # Location can be different casing
                location = None
                for k, v in headers.items():
                    if str(k).lower() == "location":
                        location = v
                        break

                # Server-side redirect
                if int(status) in (301, 302, 303, 307, 308) and location:
                    if self._location_points_external(location):
                        base = get_base_score("high")
                        confidence = 0.95
                        risk = calculate_risk(base, confidence)

                        findings.append(validate_finding(Finding(
                            vuln_type="open_redirect",
                            severity="high",
                            parameter=param,
                            url=test_url,
                            confidence=confidence,
                            risk_score=risk,
                            payload=payload,
                            evidence=f"status={status} location={location}"
                        )))
                        break  # stop payloads for this param

                # Client-side redirect (meta/js)
                if int(status) == 200 and self._body_has_client_redirect(body):
                    evidence = f"client-side redirect markers reference {self.TEST_HOST}"
                    log_info(f"[OpenRedirect] Client-side redirect signal observed for param={param}")

                    self.client_side_signals.append({
                        "parameter": param,
                        "url": test_url,
                        "payload": payload,
                        "evidence": evidence
                    })
                    break  # stop payloads for this param

        return findings
