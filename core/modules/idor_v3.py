# core/modules/idor_v3.py

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import re

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk
from core.logger import log_info


class IDORv3Module:
    """
    IDOR v3 (DIFF-BASED) — hardened version.

    ADDITIONS (non-logic):
    - Debug logging
    - Defensive guards
    - Better trace visibility

    Detection logic remains unchanged.
    """

    COMMON_ID_PARAMS = {
        "id", "user", "user_id", "uid", "account", "account_id",
        "profile", "profile_id", "order", "order_id", "doc", "doc_id",
        "file", "file_id", "invoice", "invoice_id"
    }

    LENGTH_DIFF_THRESHOLD = 0.25  # 25% body size change required

    def __init__(self, request_engine):

        log_info("[IDORv3] Initializing module")

        self.auth_engine = request_engine

        # Guest engine = same config, but NO cookies
        self.guest_engine = request_engine.clone()

        try:
            self.guest_engine.clear_cookies()
        except Exception:
            pass

    # -----------------------------
    # Helpers
    # -----------------------------

    def _set_param(self, url, param, value):

        parsed = urlparse(url)
        q = parse_qs(parsed.query)

        if param not in q:
            return None

        q[param] = [str(value)]
        new_query = urlencode(q, doseq=True)

        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment
        ))

    def _normalize_body(self, body):

        if not body:
            return ""

        # collapse whitespace
        body = " ".join(body.split())

        # remove long hex tokens (csrf/session)
        body = re.sub(r"[a-f0-9]{32,}", "", body, flags=re.IGNORECASE)

        # remove timestamps
        body = re.sub(r"\d{10,}", "", body)

        return body

    def _resp_signature(self, resp):
        """
        Stable signature for diffing responses.
        """

        if not resp:
            return ("NO_RESP", 0, 0)

        status = int(resp.get("status_code") or 0)

        body = resp.get("body") or ""

        body_norm = self._normalize_body(body)

        length = len(body_norm)

        head = body_norm[:300]
        tail = body_norm[-300:] if length > 300 else body_norm

        return (status, length, hash(head + "||" + tail))

    def _length_delta(self, resp_a, resp_b):

        a_len = self._resp_signature(resp_a)[1]
        b_len = self._resp_signature(resp_b)[1]

        if a_len == 0 or b_len == 0:
            return 1.0

        return abs(a_len - b_len) / max(a_len, b_len)

    def _is_denied(self, resp):

        if not resp:
            return True

        status = int(resp.get("status_code") or 0)

        return status in (401, 403)

    def _is_ok(self, resp):

        if not resp:
            return False

        status = int(resp.get("status_code") or 0)

        return status in (200, 201, 202, 204)

    def _seems_authenticated_context(self, auth_base, guest_base):
        """
        HARD GATE:
        Only run IDOR checks if authenticated context differs from guest.
        """

        a_sig = self._resp_signature(auth_base)
        g_sig = self._resp_signature(guest_base)

        if a_sig == g_sig:
            return False

        if self._is_ok(auth_base) and self._is_denied(guest_base):
            return True

        a_status = int((auth_base or {}).get("status_code") or 0)
        g_status = int((guest_base or {}).get("status_code") or 0)

        if a_status != g_status:
            return True

        return True

    # -----------------------------
    # Main
    # -----------------------------

    def detect(self, url):

        log_info(f"[IDORv3] Scanning URL: {url}")

        findings = []

        parsed = urlparse(url)
        q = parse_qs(parsed.query)

        if not q:
            log_info("[IDORv3] No query parameters detected")
            return findings

        candidates = []

        for k, v in q.items():

            if not v:
                continue

            val = v[0]

            if k in self.COMMON_ID_PARAMS:
                candidates.append(k)
                continue

            if str(val).isdigit():
                candidates.append(k)

        if not candidates:
            log_info("[IDORv3] No candidate ID parameters")
            return findings

        log_info(f"[IDORv3] Candidate parameters: {candidates}")

        MAX_REQUESTS = 18
        req_count = 0

        def safe_get(engine, u, **kwargs):

            nonlocal req_count

            if req_count >= MAX_REQUESTS:
                log_info("[IDORv3] Request budget exhausted")
                return None

            req_count += 1

            return engine.get(u, **kwargs)

        # Baseline auth vs guest
        auth_base = safe_get(self.auth_engine, url, allow_redirects=True)
        guest_base = safe_get(self.guest_engine, url, allow_redirects=True)

        if not self._seems_authenticated_context(auth_base, guest_base):

            log_info("[IDORv3] Not an authenticated context, skipping")

            return findings

        for param in candidates:

            original_val = q.get(param, [""])[0]

            if not str(original_val).isdigit():
                continue

            base_int = int(original_val)

            test_values = [
                base_int + 1,
                base_int + 2,
                max(1, base_int - 1)
            ]

            for tv in test_values:

                test_url = self._set_param(url, param, tv)

                if not test_url:
                    continue

                auth_test = safe_get(
                    self.auth_engine,
                    test_url,
                    allow_redirects=True
                )

                guest_test = safe_get(
                    self.guest_engine,
                    test_url,
                    allow_redirects=True
                )

                # ---------- Unauthenticated IDOR ----------

                if self._is_denied(guest_base) and self._is_ok(guest_test):

                    base = get_base_score("critical")
                    confidence = 0.95
                    risk = calculate_risk(base, confidence)

                    findings.append(validate_finding(Finding(
                        vuln_type="idor_unauthenticated_access_v3",
                        severity="critical",
                        parameter=param,
                        url=test_url,
                        confidence=confidence,
                        risk_score=risk
                    )))

                    log_info("[IDORv3] Unauthenticated IDOR detected")

                    break

                # ---------- Horizontal IDOR ----------

                if self._is_ok(auth_test):

                    sig_changed = (
                        self._resp_signature(auth_test)
                        != self._resp_signature(auth_base)
                    )

                    size_delta = self._length_delta(auth_base, auth_test)

                    if sig_changed and size_delta > self.LENGTH_DIFF_THRESHOLD:

                        base = get_base_score("high")
                        confidence = 0.85
                        risk = calculate_risk(base, confidence)

                        findings.append(validate_finding(Finding(
                            vuln_type="idor_horizontal_v3",
                            severity="high",
                            parameter=param,
                            url=test_url,
                            confidence=confidence,
                            risk_score=risk
                        )))

                        log_info("[IDORv3] Horizontal IDOR detected")

                        break

        log_info(f"[IDORv3] Total findings: {len(findings)}")

        return findings