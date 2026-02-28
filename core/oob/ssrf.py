# core/oob/ssrf.py

import socket
import ipaddress
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class SSRFDetector:

    def __init__(self, request_engine):
        self.request_engine = request_engine

    # ==========================================================
    # ORIGINAL INJECT (UNCHANGED)
    # ==========================================================

    def _inject(self, url, param, payload):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if param not in params:
            return None

        params[param] = [payload]
        new_query = urlencode(params, doseq=True)

        return urlunparse(parsed._replace(query=new_query))

    # ==========================================================
    # ORIGINAL INTERNAL IP CHECK (UNCHANGED)
    # ==========================================================

    def _is_internal_ip(self, hostname):
        try:
            ip = socket.gethostbyname(hostname)
            ip_obj = ipaddress.ip_address(ip)

            return (
                ip_obj.is_private or
                ip_obj.is_loopback or
                ip_obj.is_reserved or
                ip_obj.is_link_local
            )
        except Exception:
            return False

    # ==========================================================
    # EXPANDED REBINDING PAYLOADS (ADDITIVE)
    # ==========================================================

    def _generate_rebinding_payloads(self):

        return [
            # Basic localhost
            "http://127.0.0.1",
            "http://localhost",
            "http://0.0.0.0",
            "http://[::1]",

            # Integer & hex encoding
            "http://2130706433",
            "http://0x7f000001",

            # Metadata
            "http://169.254.169.254",
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/user-data/",

            # Cloud alternatives
            "http://metadata.google.internal",
            "http://100.100.100.200",

            # DNS rebinding style
            "http://127.0.0.1.nip.io",
            "http://localhost.localdomain",

            # Internal ports
            "http://127.0.0.1:22",
            "http://127.0.0.1:3306",
            "http://127.0.0.1:6379",
            "http://127.0.0.1:8080",
        ]

    # ==========================================================
    # HARDENED RESPONSE DIFFERENCE CHECK (IMPROVED)
    # ==========================================================

    def _significant_difference(self, baseline, response):

        try:
            base_body = baseline.get("body", "") if baseline else ""
            new_body = response.get("body", "") if response else ""

            base_status = baseline.get("status_code") if baseline else None
            new_status = response.get("status_code") if response else None

            base_len = len(base_body)
            new_len = len(new_body)

            length_diff = abs(base_len - new_len)

            # Meaningful structural shift
            if length_diff > 100 and length_diff > (base_len * 0.1):
                return True

            if base_status != new_status:
                return True

            return False

        except Exception:
            return False

    # ==========================================================
    # HARDENED DETECT (LOGIC PRESERVED + ADDITIONS)
    # ==========================================================

    def detect(self, url):

        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        try:
            baseline = self.request_engine.get(url)
        except Exception:
            baseline = {}

        rebinding_payloads = self._generate_rebinding_payloads()

        # Adaptive slicing (safe additive logic)
        try:
            from core.adaptive_profile import AdaptiveScanProfile
            adaptive = AdaptiveScanProfile(self.request_engine, url)
            rebinding_payloads = rebinding_payloads[:adaptive.max_ssrf_payloads()]
        except Exception:
            pass

        # Protocol confusion payloads (additive)
        protocol_payloads = [
            "file:///etc/passwd",
            "file:///c:/windows/win.ini",
            "gopher://127.0.0.1:6379/_INFO",
        ]

        for param in params:

            original_value = params[param][0]

            # Skip numeric parameters (false positive reduction)
            if original_value.isdigit():
                continue

            # ==================================================
            # REBINDING & INTERNAL SERVICE TESTS
            # ==================================================

            for payload in rebinding_payloads:

                injected = self._inject(url, param, payload)
                if not injected:
                    continue

                try:
                    response = self.request_engine.get(injected)
                except Exception:
                    continue

                body = response.get("body", "")
                status = response.get("status_code")

                hostname = urlparse(payload).hostname

                # DNS rebinding detection
                if hostname and self._is_internal_ip(hostname):

                    if (
                        status
                        and status in [200, 301, 302, 401, 403]
                        and self._significant_difference(baseline, response)
                    ):

                        base = get_base_score("high")
                        conf = 0.85
                        risk = calculate_risk(base, conf)

                        findings.append(validate_finding(Finding(
                            vuln_type="ssrf_dns_rebinding",
                            severity="high",
                            parameter=param,
                            url=injected,
                            confidence=conf,
                            risk_score=risk
                        )))

                        break

                # Cloud metadata detection
                if "169.254.169.254" in payload:

                    lower_body = body.lower()

                    metadata_indicators = [
                        "instance-id",
                        "ami-id",
                        "iam",
                        "security-credentials"
                    ]

                    if any(indicator in lower_body for indicator in metadata_indicators):

                        base = get_base_score("critical")
                        conf = 0.95
                        risk = calculate_risk(base, conf)

                        findings.append(validate_finding(Finding(
                            vuln_type="ssrf_cloud_metadata",
                            severity="critical",
                            parameter=param,
                            url=injected,
                            confidence=conf,
                            risk_score=risk
                        )))

                        break

            # ==================================================
            # PROTOCOL CONFUSION TESTS (ADDITIVE)
            # ==================================================

            for payload in protocol_payloads:

                injected = self._inject(url, param, payload)
                if not injected:
                    continue

                try:
                    response = self.request_engine.get(injected)
                except Exception:
                    continue

                body = response.get("body", "").lower()

                if "root:x:" in body or "[extensions]" in body:

                    base = get_base_score("critical")
                    conf = 0.95
                    risk = calculate_risk(base, conf)

                    findings.append(validate_finding(Finding(
                        vuln_type="ssrf_protocol_confusion",
                        severity="critical",
                        parameter=param,
                        url=injected,
                        confidence=conf,
                        risk_score=risk
                    )))

                    break

        return findings


# ==========================================================
# SAFE BANNER (ONLY IF RUN DIRECTLY)
# ==========================================================

if __name__ == "__main__":
    print("HARDENED SSRF DETECTOR ACTIVE")