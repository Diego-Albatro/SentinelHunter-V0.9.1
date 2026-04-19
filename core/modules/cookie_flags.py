from urllib.parse import urlparse, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


WEAK_GENERIC_PATH_NAMES = {"s", "r", "go", "api", "rest"}
WEAK_GENERIC_PATH_MARKERS = ("bootstrap", "loader", "redirect", "shell")


def _site_root(url):
    parsed = urlparse(str(url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return str(url or "").strip()

    return urlunparse(parsed._replace(path="/", params="", query="", fragment=""))


def _is_weak_generic_endpoint(url):
    parsed = urlparse(str(url or "").strip())
    path = (parsed.path or "/").strip()
    stripped = path.strip("/")

    if not stripped:
        return False

    lower_path = stripped.lower()
    segments = [segment for segment in lower_path.split("/") if segment]
    last_segment = segments[-1] if segments else lower_path

    if len(stripped) < 3:
        return True

    if last_segment in WEAK_GENERIC_PATH_NAMES:
        return True

    return any(marker in lower_path for marker in WEAK_GENERIC_PATH_MARKERS)


def _prefer_human_endpoint(candidate_urls, fallback_url):
    candidates = [str(url or "").strip() for url in list(candidate_urls or [])]
    fallback = str(fallback_url or "").strip()

    for candidate in candidates:
        if candidate and not _is_weak_generic_endpoint(candidate):
            return candidate

    if fallback and not _is_weak_generic_endpoint(fallback):
        return fallback

    root_source = fallback or next((candidate for candidate in candidates if candidate), "")
    return _site_root(root_source) or root_source


class CookieFlagsModule:

    REQUIRED_FLAGS = ["secure", "httponly"]

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def detect(self, target):
        findings = []

        response = self.request_engine.get(target)
        if not response:
            return findings
        affected_url = _prefer_human_endpoint(
            [response.get("url"), target],
            target
        )

        headers = response.get("headers", {})
        set_cookie_headers = []

        # NEW (ADDITIVE): Prefer explicit multi-cookie list if RequestEngine provides it
        sc = response.get("set_cookie")
        if isinstance(sc, list) and sc:
            set_cookie_headers.extend(sc)

        # Original logic (fallback)
        if not set_cookie_headers:
            for k, v in headers.items():
                if k.lower() == "set-cookie":
                    set_cookie_headers.append(v)

        if not set_cookie_headers:
            return findings

        for cookie_header in set_cookie_headers:

            cookie_text = str(cookie_header)
            lower_cookie = str(cookie_header).lower()
            cookie_name = cookie_text.split("=", 1)[0].strip() or "cookie"

            for flag in self.REQUIRED_FLAGS:
                if flag not in lower_cookie:

                    base = get_base_score("medium")
                    confidence = 0.9
                    risk = calculate_risk(base, confidence)

                    findings.append(validate_finding(Finding(
                        vuln_type="missing_cookie_flag",
                        severity="medium",
                        parameter=flag.upper(),
                        url=affected_url,
                        confidence=confidence,
                        risk_score=risk,
                        evidence=f"{cookie_name} missing {flag}"
                    )))

        return findings
