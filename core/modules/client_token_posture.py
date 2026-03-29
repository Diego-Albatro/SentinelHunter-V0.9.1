import re

from bs4 import BeautifulSoup

from core.logger import log_info
from core.models import Finding
from core.scoring import calculate_risk, get_base_score
from core.validator import validate_finding


class ClientTokenPostureModule:

    STORAGE_PATTERNS = [
        re.compile(
            r'(?i)(localStorage|sessionStorage)\.setItem\(\s*["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']\s*\)'
        ),
        re.compile(
            r'(?i)(localStorage|sessionStorage)\s*\[\s*["\']([^"\']+)["\']\s*\]\s*=\s*["\']([^"\']+)["\']'
        ),
        re.compile(
            r'(?i)(localStorage|sessionStorage)\.([A-Za-z0-9_$]+)\s*=\s*["\']([^"\']+)["\']'
        ),
    ]

    JWT_PATTERN = re.compile(r'eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}')
    BEARER_PATTERN = re.compile(r'Bearer\s+[A-Za-z0-9\-._~+/=]{20,}', re.IGNORECASE)

    AUTH_KEY_HINTS = [
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "id_token",
        "idtoken",
        "jwt",
        "authorization",
        "bearer",
    ]

    BOOTSTRAP_HINTS = [
        "__initial_state__",
        "__next_data__",
        "__nuxt__",
        "__apollo_state__",
        "preloadedstate",
        "bootstrap",
        "window.__",
    ]

    BOOTSTRAP_TOKEN_PATTERN = re.compile(
        r'(?i)["\']?(access_token|accesstoken|auth_token|authtoken|id_token|idtoken|jwt|authorization|bearer)["\']?\s*[:=]\s*["\']([^"\']+)["\']'
    )

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self._seen_findings = set()

    def _normalize_text(self, value):
        return " ".join(str(value or "").lower().split())

    def _looks_like_auth_key(self, key):
        normalized = self._normalize_text(key).replace(" ", "")
        return any(hint in normalized for hint in self.AUTH_KEY_HINTS)

    def _extract_token_material(self, value):
        jwt_match = self.JWT_PATTERN.search(str(value or ""))
        if jwt_match:
            return "jwt", jwt_match.group(0)

        bearer_match = self.BEARER_PATTERN.search(str(value or ""))
        if bearer_match:
            return "bearer", bearer_match.group(0)

        return None, None

    def _preview(self, token_value):
        token_value = str(token_value or "")
        if len(token_value) <= 20:
            return token_value
        return token_value[:12] + "..." + token_value[-5:]

    def _add_finding(self, findings, vuln_type, severity, parameter, url, evidence):
        key = (vuln_type, parameter, url)
        if key in self._seen_findings:
            return

        self._seen_findings.add(key)

        base = get_base_score(severity)
        confidence = 0.95
        risk = calculate_risk(base, confidence)

        findings.append(validate_finding(Finding(
            vuln_type=vuln_type,
            severity=severity,
            parameter=parameter,
            url=url,
            confidence=confidence,
            risk_score=risk,
            evidence=evidence
        )))

    def detect(self, target):
        findings = []
        self._seen_findings = set()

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

        for script in soup.find_all("script"):
            script_body = script.string or script.get_text(" ", strip=False) or ""
            if not script_body.strip():
                continue

            for pattern in self.STORAGE_PATTERNS:
                for storage_name, storage_key, storage_value in pattern.findall(script_body):
                    if not self._looks_like_auth_key(storage_key):
                        continue

                    token_kind, token_value = self._extract_token_material(storage_value)
                    if not token_value:
                        continue

                    storage_name_l = str(storage_name).lower()
                    severity = "high" if storage_name_l == "localstorage" else "medium"
                    vuln_type = (
                        "client_token_in_local_storage"
                        if storage_name_l == "localstorage"
                        else "client_token_in_session_storage"
                    )
                    evidence = (
                        f"{storage_name} stores {token_kind}-style material under {storage_key}: "
                        f"{self._preview(token_value)}"
                    )
                    self._add_finding(findings, vuln_type, severity, storage_name, target, evidence)

            script_body_l = self._normalize_text(script_body)
            script_type = self._normalize_text(script.get("type"))
            looks_like_bootstrap = (
                "json" in script_type or
                any(hint in script_body_l for hint in self.BOOTSTRAP_HINTS)
            )

            if not looks_like_bootstrap:
                continue

            for bootstrap_key, bootstrap_value in self.BOOTSTRAP_TOKEN_PATTERN.findall(script_body):
                if not self._looks_like_auth_key(bootstrap_key):
                    continue

                token_kind, token_value = self._extract_token_material(bootstrap_value)
                if not token_value:
                    continue

                evidence = (
                    f"bootstrap state embeds {token_kind}-style material in {bootstrap_key}: "
                    f"{self._preview(token_value)}"
                )
                self._add_finding(
                    findings,
                    "embedded_client_auth_token",
                    "high",
                    bootstrap_key,
                    target,
                    evidence
                )

        if findings:
            log_info(f"[Crypto] Client-side token findings: {len(findings)}")

        return findings
