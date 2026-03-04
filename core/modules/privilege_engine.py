# core/modules/privilege_engine.py

from urllib.parse import urljoin
from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class PrivilegeEngineModule:
    """
    Privilege Escalation / Role Diff Engine v1

    Detects:
    - Vertical privilege boundary exposure
    - Role-based content leakage
    """

    ADMIN_PATHS = [
        "/admin",
        "/admin/",
        "/admin/dashboard",
        "/admin/users",
        "/admin/settings",
        "/api/admin",
        "/dashboard",
    ]

    LENGTH_DIFF_THRESHOLD = 0.30  # 30% body size difference

    def __init__(self, request_engine):
        self.auth_engine = request_engine

        self.guest_engine = request_engine.clone()
        try:
            self.guest_engine.clear_cookies()
        except Exception:
            pass

    # -----------------------------
    # Helpers
    # -----------------------------
    def _resp_signature(self, resp):
        if not resp:
            return ("NO_RESP", 0)

        status = int(resp.get("status_code") or 0)
        body = resp.get("body") or ""
        body_norm = " ".join(body.split())
        return (status, len(body_norm))

    def _length_delta(self, resp_a, resp_b):
        a_len = self._resp_signature(resp_a)[1]
        b_len = self._resp_signature(resp_b)[1]

        if a_len == 0 or b_len == 0:
            return 1.0

        return abs(a_len - b_len) / max(a_len, b_len)

    def _is_denied(self, resp):
        if not resp:
            return True
        return int(resp.get("status_code") or 0) in (401, 403)

    def _is_ok(self, resp):
        if not resp:
            return False
        return int(resp.get("status_code") or 0) in (200, 201, 202)

    # -----------------------------
    # Main
    # -----------------------------
    def detect(self, base_url):
        findings = []

        MAX_REQUESTS = 20
        req_count = 0

        def safe_get(engine, url):
            nonlocal req_count
            if req_count >= MAX_REQUESTS:
                return None
            req_count += 1
            return engine.get(url, allow_redirects=True)

        for path in self.ADMIN_PATHS:

            target = urljoin(base_url, path)

            auth_resp = safe_get(self.auth_engine, target)
            guest_resp = safe_get(self.guest_engine, target)

            if not auth_resp and not guest_resp:
                continue

            # ---------- Case 1: Guest can access admin ----------
            if self._is_ok(guest_resp) and self._is_ok(auth_resp):

                # Compare content difference
                delta = self._length_delta(auth_resp, guest_resp)

                if delta > self.LENGTH_DIFF_THRESHOLD:

                    base = get_base_score("high")
                    confidence = 0.90
                    risk = calculate_risk(base, confidence)

                    findings.append(validate_finding(Finding(
                        vuln_type="privilege_role_exposure_v1",
                        severity="high",
                        parameter="role_diff",
                        url=target,
                        confidence=confidence,
                        risk_score=risk
                    )))

            # ---------- Case 2: Auth works, guest denied ----------
            elif self._is_ok(auth_resp) and self._is_denied(guest_resp):

                base = get_base_score("medium")
                confidence = 0.85
                risk = calculate_risk(base, confidence)

                findings.append(validate_finding(Finding(
                    vuln_type="privilege_boundary_detected_v1",
                    severity="medium",
                    parameter="auth_boundary",
                    url=target,
                    confidence=confidence,
                    risk_score=risk
                )))

        return findings