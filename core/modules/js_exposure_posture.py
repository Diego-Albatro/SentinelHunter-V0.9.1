import hashlib
import re
from urllib.parse import urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from core.js_endpoint_extractor import JSEndpointExtractor
from core.logger import log_info
from core.models import Finding
from core.scoring import calculate_risk, get_base_score
from core.validator import validate_finding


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


class JSExposurePostureModule:

    MAX_FIRST_PARTY_SCRIPTS = 6
    MAX_ENDPOINT_SIGNALS = 25

    BOOTSTRAP_HINTS = [
        "__next_data__",
        "__nuxt__",
        "__initial_state__",
        "__apollo_state__",
        "preloadedstate",
        "bootstrap",
        "hydration",
    ]

    DATA_BLOB_HINTS = [
        "data-state",
        "data-props",
        "data-bootstrap",
        "data-hydration",
        "data-json",
    ]

    WEAK_NAME_HINTS = {
        "token",
        "key",
        "secret",
        "config",
    }

    SENSITIVE_NAME_HINTS = [
        "clientsecret",
        "secretkey",
        "privatekey",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "sessiontoken",
        "authorization",
        "bearertoken",
        "awssecretaccesskey",
        "awsaccesskeyid",
        "xapikey",
        "apikey",
    ]

    AUTH_NAME_HINTS = [
        "authorization",
        "bearer",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "sessiontoken",
    ]

    ASSIGNMENT_PATTERNS = [
        re.compile(
            r'(?is)["\'](?P<name>[A-Za-z0-9_$-]{3,64})["\']\s*:\s*["\'](?P<value>[^"\r\n]{8,400})["\']'
        ),
        re.compile(
            r'(?is)\b(?P<name>[A-Za-z_$][A-Za-z0-9_$-]{2,64})\b\s*[:=]\s*["\'](?P<value>[^"\r\n]{8,400})["\']'
        ),
    ]

    PEM_PATTERN = re.compile(
        r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----',
        re.IGNORECASE | re.DOTALL
    )
    JWT_PATTERN = re.compile(r'eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}')
    BEARER_PATTERN = re.compile(r'Bearer\s+[A-Za-z0-9\-._~+/=]{20,}', re.IGNORECASE)
    STRIPE_LIVE_PATTERN = re.compile(r'sk_live_[0-9A-Za-z]{16,}', re.IGNORECASE)
    HIGH_ENTROPY_PATTERN = re.compile(r'^[A-Za-z0-9/_+=.\-]{24,}$')

    PLACEHOLDER_MARKERS = [
        "example",
        "sample",
        "placeholder",
        "changeme",
        "replace_me",
        "replace-this",
        "dummy",
        "your_",
        "todo",
    ]

    PUBLIC_OR_TEST_PREFIXES = (
        "gtm-",
        "ua-",
        "g-",
        "ca-pub-",
        "pk_live_",
        "pk_test_",
        "sk_test_",
        "aiza",
    )

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.js_surface_signals = []
        self.discovered_js_endpoints = []
        self._endpoint_set = set()
        self._signal_set = set()
        self._finding_set = set()

    def _safe_get(self, url):
        try:
            try:
                return self.request_engine.get(url, allow_redirects=True)
            except TypeError:
                return self.request_engine.get(url)
        except Exception:
            return None

    def _normalize_name(self, value):
        return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())

    def _same_site(self, base_url, candidate_url):
        base_host = (urlparse(base_url).hostname or "").lower()
        candidate_host = (urlparse(candidate_url).hostname or "").lower()

        if not candidate_host:
            return True

        if candidate_host == base_host:
            return True

        return (
            candidate_host.endswith("." + base_host) or
            base_host.endswith("." + candidate_host)
        )

    def _preview(self, value):
        value = str(value or "").strip()

        if "PRIVATE KEY" in value:
            return "-----BEGIN PRIVATE KEY-----"

        if len(value) <= 20:
            return value

        return value[:12] + "..." + value[-5:]

    def _looks_like_sensitive_name(self, name):
        normalized = self._normalize_name(name)

        if not normalized or normalized in self.WEAK_NAME_HINTS:
            return False

        return any(hint in normalized for hint in self.SENSITIVE_NAME_HINTS)

    def _looks_auth_like_name(self, name):
        normalized = self._normalize_name(name)
        return any(hint in normalized for hint in self.AUTH_NAME_HINTS)

    def _looks_like_public_or_test_value(self, value):
        value_l = str(value or "").strip().lower()

        if not value_l:
            return True

        if value_l in {"true", "false", "null", "undefined"}:
            return True

        if any(marker in value_l for marker in self.PLACEHOLDER_MARKERS):
            return True

        if value_l.startswith(self.PUBLIC_OR_TEST_PREFIXES):
            return True

        if re.fullmatch(r"[x*]{8,}", value_l):
            return True

        if len(set(value_l)) <= 2 and len(value_l) >= 16:
            return True

        if value_l.startswith(("http://", "https://", "//")):
            return True

        return False

    def _looks_high_entropy(self, value):
        value = str(value or "").strip()

        if len(value) < 24 or len(value) > 400:
            return False

        if any(ch.isspace() for ch in value):
            return False

        if not self.HIGH_ENTROPY_PATTERN.fullmatch(value):
            return False

        char_classes = 0
        char_classes += any(ch.islower() for ch in value)
        char_classes += any(ch.isupper() for ch in value)
        char_classes += any(ch.isdigit() for ch in value)
        char_classes += any(ch in "/_+=.-" for ch in value)

        unique_chars = len(set(value))

        if char_classes >= 3 and unique_chars >= 10:
            return True

        if char_classes >= 2 and len(value) >= 40 and unique_chars >= 12:
            return True

        return False

    def _classify_secret_value(self, name, value):
        value = str(value or "").strip()

        if not value or self._looks_like_public_or_test_value(value):
            return None

        if self.PEM_PATTERN.search(value):
            return {
                "vuln_type": "exposed_private_key_material",
                "severity": "critical",
                "label": "private key material"
            }

        if self.JWT_PATTERN.search(value):
            if self._looks_auth_like_name(name):
                return {
                    "vuln_type": "exposed_client_secret_material",
                    "severity": "high",
                    "label": "jwt-style token"
                }
            return None

        if self.BEARER_PATTERN.search(value):
            if self._looks_auth_like_name(name):
                return {
                    "vuln_type": "exposed_client_secret_material",
                    "severity": "high",
                    "label": "bearer token"
                }
            return None

        if self.STRIPE_LIVE_PATTERN.search(value):
            return {
                "vuln_type": "exposed_client_secret_material",
                "severity": "high",
                "label": "live secret key material"
            }

        if not self._looks_like_sensitive_name(name):
            return None

        if self._looks_high_entropy(value):
            severity = "medium" if "apikey" in self._normalize_name(name) else "high"
            return {
                "vuln_type": "exposed_client_secret_material",
                "severity": severity,
                "label": "secret-like credential material"
            }

        return None

    def _record_signal(self, signal_type, url, **extra):
        key = (signal_type, url, extra.get("source_context"))
        if key in self._signal_set:
            return

        self._signal_set.add(key)

        signal = {
            "type": signal_type,
            "url": url
        }
        signal.update(extra)
        self.js_surface_signals.append(signal)

    def _record_endpoint(self, endpoint, source_context):
        if endpoint in self._endpoint_set:
            return

        self._endpoint_set.add(endpoint)
        self.discovered_js_endpoints.append(endpoint)

        if len(self.discovered_js_endpoints) <= self.MAX_ENDPOINT_SIGNALS:
            self._record_signal(
                "js_endpoint",
                endpoint,
                source_context=source_context
            )

    def _add_finding(
        self,
        findings,
        vuln_type,
        severity,
        parameter,
        url,
        evidence,
        raw_value,
        fallback_url=None
    ):
        value_hash = hashlib.sha256(str(raw_value or "").encode("utf-8")).hexdigest()
        key = (vuln_type, self._normalize_name(parameter), value_hash)

        if key in self._finding_set:
            return

        self._finding_set.add(key)

        base = get_base_score(severity)
        confidence = 0.95
        risk = calculate_risk(base, confidence)
        affected_url = _prefer_human_endpoint([url], fallback_url or url)

        findings.append(validate_finding(Finding(
            vuln_type=vuln_type,
            severity=severity,
            parameter=parameter,
            url=affected_url,
            confidence=confidence,
            risk_score=risk,
            evidence=evidence
        )))

    def _scan_text_source(self, text, source_context, source_url, findings, fallback_url=None):
        text = str(text or "")
        if not text.strip():
            return

        for pem_match in self.PEM_PATTERN.findall(text):
            evidence = (
                f"{source_context} exposes private key material: "
                f"{self._preview(pem_match)}"
            )
            self._add_finding(
                findings,
                "exposed_private_key_material",
                "critical",
                "PRIVATE_KEY",
                source_url,
                evidence,
                pem_match,
                fallback_url=fallback_url
            )

        for pattern in self.ASSIGNMENT_PATTERNS:
            for match in pattern.finditer(text):
                name = match.group("name")
                value = match.group("value")

                classification = self._classify_secret_value(name, value)
                if not classification:
                    continue

                evidence = (
                    f"{source_context} exposes {classification['label']} in {name}: "
                    f"{self._preview(value)}"
                )
                self._add_finding(
                    findings,
                    classification["vuln_type"],
                    classification["severity"],
                    name,
                    source_url,
                    evidence,
                    value,
                    fallback_url=fallback_url
                )

    def detect(self, target):
        findings = []
        self.js_surface_signals = []
        self.discovered_js_endpoints = []
        self._endpoint_set = set()
        self._signal_set = set()
        self._finding_set = set()

        inline_scripts_analyzed = 0
        data_blobs_analyzed = 0
        first_party_fetched = 0
        third_party_scripts = set()

        response = self._safe_get(target)
        body = ""

        if response:
            body = response.get("body", "") or ""
            page_url = _prefer_human_endpoint(
                [response.get("url"), target],
                target
            )
        else:
            page_url = _prefer_human_endpoint([target], target)

        if body:
            soup = BeautifulSoup(body, "html.parser")
            first_party_scripts = []

            for script in soup.find_all("script"):
                script_src = script.get("src")

                if script_src:
                    resolved_src = urljoin(target, script_src)

                    if self._same_site(target, resolved_src):
                        if resolved_src not in first_party_scripts:
                            first_party_scripts.append(resolved_src)
                            self._record_signal(
                                "first_party_script_asset",
                                resolved_src,
                                source_context="first-party script source"
                            )
                    else:
                        third_party_scripts.add(resolved_src)
                        self._record_signal(
                            "third_party_script",
                            resolved_src,
                            source_context="third-party script source"
                        )
                    continue

                script_body = script.string or script.get_text(" ", strip=False) or ""
                if not script_body.strip():
                    continue

                inline_scripts_analyzed += 1

                script_type = str(script.get("type") or "").lower()
                script_id = str(script.get("id") or "").lower()
                script_body_l = script_body[:300].lower()

                if "json" in script_type or any(
                    hint in script_id or hint in script_body_l
                    for hint in self.BOOTSTRAP_HINTS
                ):
                    source_context = "bootstrap state"
                else:
                    source_context = "inline script"

                for endpoint in JSEndpointExtractor.extract(script_body, target):
                    self._record_endpoint(endpoint, source_context)

                self._scan_text_source(script_body, source_context, page_url, findings, fallback_url=target)

            for tag in soup.find_all(True):
                for attr_name, attr_value in tag.attrs.items():
                    attr_name_l = str(attr_name or "").lower()

                    if not any(hint in attr_name_l for hint in self.DATA_BLOB_HINTS):
                        continue

                    if isinstance(attr_value, list):
                        attr_value = " ".join(str(item) for item in attr_value)

                    attr_value = str(attr_value or "")

                    if len(attr_value) < 24:
                        continue

                    data_blobs_analyzed += 1
                    self._scan_text_source(attr_value, "HTML data blob", page_url, findings, fallback_url=target)

            for script_url in first_party_scripts[:self.MAX_FIRST_PARTY_SCRIPTS]:
                script_response = self._safe_get(script_url)
                if not script_response:
                    continue

                script_body = script_response.get("body", "") or ""
                if not script_body.strip():
                    continue

                first_party_fetched += 1
                source_context = f"first-party JS asset {urlparse(script_url).path or script_url}"

                for endpoint in JSEndpointExtractor.extract(script_body, script_url):
                    self._record_endpoint(endpoint, source_context)

                self._scan_text_source(script_body, source_context, script_url, findings, fallback_url=target)

        log_info(
            f"[JS] Inline scripts analyzed: {inline_scripts_analyzed} | "
            f"data blobs: {data_blobs_analyzed} | "
            f"first-party JS fetched: {first_party_fetched} | "
            f"third-party scripts: {len(third_party_scripts)} | "
            f"endpoints discovered: {len(self.discovered_js_endpoints)} | "
            f"secret findings: {len(findings)}"
        )

        return findings
