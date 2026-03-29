from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from core.logger import log_info
from core.models import Finding
from core.scoring import calculate_risk, get_base_score
from core.validator import validate_finding


class CSRFPostureModule:

    STATEFUL_METHODS = {"post", "put", "patch", "delete"}

    STATEFUL_KEYWORDS = [
        "account",
        "profile",
        "password",
        "email",
        "phone",
        "address",
        "billing",
        "shipping",
        "payment",
        "card",
        "checkout",
        "cart",
        "order",
        "preference",
        "settings",
        "save",
        "update",
        "change",
        "delete",
        "remove",
        "cancel",
        "logout",
        "sign out",
        "gift",
        "registry",
        "wishlist",
        "redeem",
        "coupon",
        "promo",
        "subscribe",
    ]

    IDEMPOTENT_KEYWORDS = [
        "search",
        "filter",
        "sort",
        "query",
        "find",
        "locator",
        "lookup",
    ]

    TOKEN_HINTS = [
        "csrf",
        "xsrf",
        "authenticity",
        "__requestverificationtoken",
        "requestverificationtoken",
        "_token",
        "_csrf",
        "csrfmiddlewaretoken",
        "nonce",
    ]

    METHOD_OVERRIDE_FIELDS = {
        "_method",
        "__method",
        "method",
        "http_method",
    }

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.csrf_surface_signals = []
        self._seen_signals = set()
        self._seen_findings = set()

    def _normalize_text(self, value):
        return " ".join(str(value or "").lower().split())

    def _record_signal(self, signal):
        key = (
            signal.get("url"),
            signal.get("method"),
            signal.get("token_present"),
            tuple(signal.get("params") or []),
        )

        if key in self._seen_signals:
            return

        self._seen_signals.add(key)
        self.csrf_surface_signals.append(signal)

    def _effective_method(self, form):
        method = self._normalize_text(form.get("method") or "get")
        if method in self.STATEFUL_METHODS:
            return method

        for field in form.find_all("input"):
            field_name = self._normalize_text(field.get("name"))
            field_value = self._normalize_text(field.get("value"))

            if field_name in self.METHOD_OVERRIDE_FIELDS and field_value in self.STATEFUL_METHODS:
                return field_value

        return method

    def _is_same_origin(self, base_url, action_url):
        base = urlparse(base_url)
        action = urlparse(action_url)

        base_host = (base.netloc or "").lower()
        action_host = (action.netloc or "").lower()

        return not action_host or action_host == base_host

    def _has_visible_csrf_token(self, fields):
        for field in fields:
            descriptor = self._normalize_text(" ".join([
                field.get("name") or "",
                field.get("id") or "",
                field.get("value") or "",
            ]))

            if any(hint in descriptor for hint in self.TOKEN_HINTS):
                return True, field.get("name") or field.get("id") or "token_field"

        return False, None

    def _looks_stateful(self, descriptor):
        if any(keyword in descriptor for keyword in self.IDEMPOTENT_KEYWORDS):
            if not any(keyword in descriptor for keyword in self.STATEFUL_KEYWORDS):
                return False

        return any(keyword in descriptor for keyword in self.STATEFUL_KEYWORDS)

    def _add_finding(self, findings, action_url, evidence):
        key = ("csrf_form_missing_token_posture", action_url)
        if key in self._seen_findings:
            return

        self._seen_findings.add(key)

        base = get_base_score("csrf")
        confidence = 0.9
        risk = calculate_risk(base, confidence)

        findings.append(validate_finding(Finding(
            vuln_type="csrf_form_missing_token_posture",
            severity="medium",
            parameter="FORM_ACTION",
            url=action_url,
            confidence=confidence,
            risk_score=risk,
            evidence=evidence
        )))

    def detect(self, target):
        findings = []
        self.csrf_surface_signals = []
        self._seen_signals = set()
        self._seen_findings = set()

        try:
            response = self.request_engine.get(target, allow_redirects=True)
        except TypeError:
            response = self.request_engine.get(target)

        if not response:
            log_info("[CSRF] Stateful forms analyzed: 0 | token-protected: 0 | missing-token: 0")
            return findings

        body = response.get("body", "") or ""
        if not body:
            log_info("[CSRF] Stateful forms analyzed: 0 | token-protected: 0 | missing-token: 0")
            return findings

        soup = BeautifulSoup(body, "html.parser")
        analyzed_count = 0
        protected_count = 0
        missing_count = 0

        for form in soup.find_all("form"):
            action = form.get("action") or target
            action_url = urljoin(target, action)

            if not self._is_same_origin(target, action_url):
                continue

            method = self._effective_method(form)
            if method not in self.STATEFUL_METHODS:
                continue

            fields = form.find_all(["input", "textarea", "select", "button"])
            field_names = [field.get("name") or "" for field in fields]
            field_ids = [field.get("id") or "" for field in fields]
            field_types = [(field.get("type") or "").lower() for field in fields]
            button_text = [field.get_text(" ", strip=True) for field in form.find_all("button")]
            form_text = form.get_text(" ", strip=True)

            descriptor = self._normalize_text(
                " ".join([action_url, method, form_text] + field_names + field_ids + field_types + button_text)
            )

            if not self._looks_stateful(descriptor):
                continue

            analyzed_count += 1

            token_present, token_field = self._has_visible_csrf_token(fields)

            signal = {
                "type": "csrf_stateful_form",
                "url": action_url,
                "method": method,
                "params": [name for name in field_names if name],
                "token_present": token_present,
                "evidence": f"form action={action_url} method={method}",
            }
            if token_field:
                signal["token_field"] = token_field

            self._record_signal(signal)

            if token_present:
                protected_count += 1
                continue

            missing_count += 1
            self._add_finding(
                findings,
                action_url,
                f"likely state-changing {method.upper()} form lacks visible anti-CSRF token field on {target}"
            )

        log_info(
            f"[CSRF] Stateful forms analyzed: {analyzed_count} | "
            f"token-protected: {protected_count} | missing-token: {missing_count}"
        )

        return findings
