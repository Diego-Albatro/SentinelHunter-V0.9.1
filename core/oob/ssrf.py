# core/oob/ssrf.py

import uuid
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
    # ORIGINAL REBINDING PAYLOADS (UNCHANGED)
    # ==========================================================

    def _generate_rebinding_payloads(self):

        return [
            "http://127.0.0.1",
            "http://localhost",
            "http://0.0.0.0",
            "http://169.254.169.254",
            "http://[::1]",
            "http://2130706433",
            "http://0x7f000001",
        ]

    # ==========================================================
    # NEW: SAFE RESPONSE DIFFERENCE CHECK
    # ==========================================================

    def _significant_difference(self, baseline, response):

        try:
            base_body = baseline.get("body", "")
            new_body = response.get("body", "")

            base_status = baseline.get("status_code")
            new_status = response.get("status_code")

            base_len = len(base_body)
            new_len = len(new_body)

            length_diff = abs(base_len - new_len)

            # Require meaningful change
            if length_diff > 100:
                return True

            if base_status != new_status:
                return True

            return False

        except Exception:
            return False

    # ==========================================================
    # HARDENED DETECT
    # ==========================================================
    print("HARDENED SSRF DETECTOR ACTIVE")

    def detect(self, url):

        findings = []

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        baseline = self.request_engine.get(url)

        rebinding_payloads = self._generate_rebinding_payloads()

        for param in params:

            original_value = params[param][0]

            # Skip purely numeric parameters (huge false-positive reducer)
            if original_value.isdigit():
                continue

            for payload in rebinding_payloads:

                injected = self._inject(url, param, payload)
                if not injected:
                    continue

                response = self.request_engine.get(injected)
                body = response.get("body", "")
                status = response.get("status_code")

                hostname = urlparse(payload).hostname

                # ==================================================
                # HARDENED DNS REBINDING DETECTION
                # ==================================================

                if hostname and self._is_internal_ip(hostname):

                    if (
                        status
                        and status < 500
                        and self._internal_response_indicator(response)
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

                # ==================================================
                # CLOUD METADATA SSRF (HARDENED)
                # ==================================================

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

        return findings