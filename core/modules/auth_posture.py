from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from core.logger import log_info
from core.models import Finding
from core.scoring import calculate_risk, get_base_score
from core.validator import validate_finding


class AuthPostureModule:

    LOGIN_KEYWORDS = [
        "login",
        "log in",
        "signin",
        "sign in",
        "sign-in",
        "authenticate"
    ]

    RESET_KEYWORDS = [
        "forgot",
        "forgot-password",
        "forgot password",
        "reset",
        "reset-password",
        "reset password",
        "recover"
    ]

    MFA_KEYWORDS = [
        "mfa",
        "2fa",
        "otp",
        "one-time",
        "verification code",
        "authenticator"
    ]

    REGISTRATION_KEYWORDS = [
        "register",
        "sign up",
        "sign-up",
        "signup",
        "create account"
    ]

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.auth_surface_signals = []
        self._seen_signals = set()

    def _normalize_text(self, value):
        return " ".join(str(value or "").lower().split())

    def _classify_surface(self, text):
        if any(keyword in text for keyword in self.MFA_KEYWORDS):
            return "mfa_surface"
        if any(keyword in text for keyword in self.RESET_KEYWORDS):
            return "password_reset_surface"
        if any(keyword in text for keyword in self.LOGIN_KEYWORDS):
            return "login_surface"
        if any(keyword in text for keyword in self.REGISTRATION_KEYWORDS):
            return "registration_surface"
        if "logout" in text or "signout" in text or "sign out" in text:
            return "logout_surface"
        return None

    def _record_signal(self, kind, url, evidence):
        key = (kind, url, evidence)
        if key in self._seen_signals:
            return

        self._seen_signals.add(key)
        self.auth_surface_signals.append({
            "type": kind,
            "url": url,
            "evidence": evidence
        })

    def detect(self, target):
        findings = []
        self.auth_surface_signals = []
        self._seen_signals = set()

        try:
            response = self.request_engine.get(target, allow_redirects=True)
        except TypeError:
            response = self.request_engine.get(target)

        if not response:
            return findings

        body = response.get("body", "") or ""
        if not body:
            return findings

        soup = BeautifulSoup(body, "html.parser")

        for link in soup.find_all("a", href=True):
            href = link.get("href") or ""
            link_url = urljoin(target, href)
            descriptor = self._normalize_text(
                " ".join([
                    href,
                    link.get_text(" ", strip=True),
                    link.get("id") or "",
                    " ".join(link.get("class") or [])
                ])
            )

            kind = self._classify_surface(descriptor)
            if kind:
                self._record_signal(kind, link_url, "link")

        for form in soup.find_all("form"):
            action = form.get("action") or target
            method = (form.get("method") or "get").lower()
            action_url = urljoin(target, action)

            fields = form.find_all(["input", "textarea", "select", "button"])
            field_names = [field.get("name") or "" for field in fields]
            field_ids = [field.get("id") or "" for field in fields]
            field_types = [(field.get("type") or "").lower() for field in fields]
            form_text = form.get_text(" ", strip=True)

            descriptor = self._normalize_text(
                " ".join([action_url, method, form_text] + field_names + field_ids + field_types)
            )

            has_password_field = "password" in field_types
            surface_kind = "login_surface" if has_password_field else self._classify_surface(descriptor)

            if surface_kind:
                self._record_signal(surface_kind, action_url, f"form method={method}")

            if not has_password_field:
                continue

            current_scheme = urlparse(target).scheme.lower()
            action_scheme = urlparse(action_url).scheme.lower() or current_scheme

            if current_scheme == "https" and action_scheme == "http":
                base = get_base_score("high")
                confidence = 0.98
                risk = calculate_risk(base, confidence)

                findings.append(validate_finding(Finding(
                    vuln_type="password_form_submits_over_http",
                    severity="high",
                    parameter="FORM_ACTION",
                    url=action_url,
                    confidence=confidence,
                    risk_score=risk,
                    evidence=f"password form action uses http from {target}"
                )))

            if method == "get":
                base = get_base_score("high")
                confidence = 0.99
                risk = calculate_risk(base, confidence)

                findings.append(validate_finding(Finding(
                    vuln_type="password_form_uses_get",
                    severity="high",
                    parameter="FORM_METHOD",
                    url=action_url,
                    confidence=confidence,
                    risk_score=risk,
                    evidence=f"password form uses GET from {target}"
                )))

        log_info(f"[Auth] Auth surface signals discovered: {len(self.auth_surface_signals)}")

        return findings
