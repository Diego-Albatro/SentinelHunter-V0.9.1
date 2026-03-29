import re
from urllib.parse import urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from core.logger import log_info
from core.models import Finding
from core.scoring import calculate_risk, get_base_score
from core.validator import validate_finding


class GraphQLOpenAPIPostureModule:

    WELL_KNOWN_PATHS = [
        "/graphql",
        "/api/graphql",
        "/graphiql",
        "/playground",
        "/swagger",
        "/swagger-ui",
        "/swagger-ui.html",
        "/swagger.json",
        "/openapi.json",
        "/openapi.yaml",
        "/openapi.yml",
        "/api-docs",
    ]

    GRAPHQL_HINTS = [
        "/graphql",
        "/api/graphql",
        "/graphiql",
        "/playground",
    ]

    OPENAPI_HINTS = [
        "/swagger",
        "/swagger-ui",
        "/swagger.json",
        "/openapi.json",
        "/openapi.yaml",
        "/openapi.yml",
        "/api-docs",
        "/redoc",
    ]

    GRAPHQL_UI_MARKERS = [
        "graphiql",
        "graphql playground",
        "apollo sandbox",
    ]

    GRAPHQL_ENDPOINT_MARKERS = [
        "must provide query string",
        "graphql",
        "query root type must be provided",
        "graphqlschema",
    ]

    OPENAPI_UI_MARKERS = [
        "swagger ui",
        "swagger-ui",
        "redoc",
    ]

    OPENAPI_SPEC_PATTERNS = [
        re.compile(r'(?im)^\s*"openapi"\s*:\s*"\d'),
        re.compile(r'(?im)^\s*"swagger"\s*:\s*"2\.0"'),
        re.compile(r'(?im)^\s*openapi:\s*["\']?\d'),
        re.compile(r'(?im)^\s*swagger:\s*["\']?2\.0'),
    ]

    def __init__(self, request_engine):
        self.request_engine = request_engine
        self.api_surface_signals = []
        self._seen_signals = set()
        self._seen_findings = set()

    def _normalize_text(self, value):
        return " ".join(str(value or "").lower().split())

    def _normalize_url(self, url):
        parsed = urlparse(str(url or ""))
        return urlunparse(parsed._replace(
            scheme=parsed.scheme.lower(),
            netloc=parsed.netloc.lower(),
            query="",
            fragment=""
        ))

    def _is_same_origin(self, base_url, candidate_url):
        base = urlparse(base_url)
        candidate = urlparse(candidate_url)

        base_host = (base.netloc or "").lower()
        candidate_host = (candidate.netloc or "").lower()

        return not candidate_host or candidate_host == base_host

    def _record_signal(self, signal):
        key = (signal.get("type"), signal.get("url"))
        if key in self._seen_signals:
            return

        self._seen_signals.add(key)
        self.api_surface_signals.append(signal)

    def _add_finding(self, findings, vuln_type, severity, parameter, url, evidence):
        key = (vuln_type, url)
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

    def _collect_candidates(self, target, body, js_endpoints=None):
        parsed_target = urlparse(target)
        base_origin = urlunparse(parsed_target._replace(path="", params="", query="", fragment=""))

        candidates = set()

        for path in self.WELL_KNOWN_PATHS:
            candidates.add(self._normalize_url(urljoin(base_origin, path)))

        soup = BeautifulSoup(body, "html.parser")

        for tag in soup.find_all(["a", "script", "link"]):
            ref = tag.get("href") or tag.get("src") or ""
            if not ref:
                continue

            ref_l = self._normalize_text(ref)
            if not any(hint in ref_l for hint in (self.GRAPHQL_HINTS + self.OPENAPI_HINTS)):
                continue

            candidate_url = self._normalize_url(urljoin(target, ref))
            if self._is_same_origin(target, candidate_url):
                candidates.add(candidate_url)

        for endpoint in js_endpoints or []:
            endpoint_l = self._normalize_text(endpoint)
            if not any(hint in endpoint_l for hint in (self.GRAPHQL_HINTS + self.OPENAPI_HINTS)):
                continue

            candidate_url = self._normalize_url(endpoint)
            if self._is_same_origin(target, candidate_url):
                candidates.add(candidate_url)

        return sorted(candidates)

    def _fetch(self, url):
        try:
            return self.request_engine.get(url, allow_redirects=True)
        except TypeError:
            return self.request_engine.get(url)
        except Exception:
            return None

    def _classify(self, url, response):
        if not response:
            return None

        status = response.get("status_code")
        body = response.get("body", "") or ""
        headers = response.get("headers", {}) or {}
        content_type = self._normalize_text(headers.get("Content-Type") or headers.get("content-type") or "")
        body_l = self._normalize_text(body[:50000])
        path_l = self._normalize_text(urlparse(url).path)

        if any(marker in body_l for marker in self.GRAPHQL_UI_MARKERS):
            return {
                "signal_type": "graphql_interface_surface",
                "finding_type": "graphql_interface_exposed",
                "severity": "medium",
                "parameter": "PATH",
                "evidence": f"interactive GraphQL UI marker observed at {url}"
            }

        if any(hint in path_l for hint in self.GRAPHQL_HINTS):
            if status in [200, 400, 405] and (
                "application/graphql" in content_type or
                any(marker in body_l for marker in self.GRAPHQL_ENDPOINT_MARKERS)
            ):
                return {
                    "signal_type": "graphql_endpoint_surface",
                    "finding_type": "graphql_endpoint_exposed",
                    "severity": "low",
                    "parameter": "PATH",
                    "evidence": f"GraphQL endpoint marker observed at {url} with status {status}"
                }

        if any(marker in body_l for marker in self.OPENAPI_UI_MARKERS):
            return {
                "signal_type": "api_docs_ui_surface",
                "finding_type": "api_docs_ui_exposed",
                "severity": "medium",
                "parameter": "PATH",
                "evidence": f"interactive API docs UI marker observed at {url}"
            }

        if any(hint in path_l for hint in self.OPENAPI_HINTS):
            if any(pattern.search(body) for pattern in self.OPENAPI_SPEC_PATTERNS):
                return {
                    "signal_type": "openapi_spec_surface",
                    "finding_type": "openapi_schema_exposed",
                    "severity": "low",
                    "parameter": "PATH",
                    "evidence": f"OpenAPI/Swagger schema marker observed at {url}"
                }

        return None

    def detect(self, target, js_endpoints=None):
        findings = []
        self.api_surface_signals = []
        self._seen_signals = set()
        self._seen_findings = set()

        base_response = self._fetch(target)
        if not base_response:
            log_info("[API] Candidates probed: 0 | confirmed surfaces: 0 | findings: 0")
            return findings

        base_body = base_response.get("body", "") or ""
        candidates = self._collect_candidates(target, base_body, js_endpoints=js_endpoints)

        confirmed_count = 0

        for candidate_url in candidates:
            response = self._fetch(candidate_url)
            classification = self._classify(candidate_url, response)
            if not classification:
                continue

            confirmed_count += 1
            self._record_signal({
                "type": classification["signal_type"],
                "url": candidate_url,
                "evidence": classification["evidence"]
            })
            self._add_finding(
                findings,
                classification["finding_type"],
                classification["severity"],
                classification["parameter"],
                candidate_url,
                classification["evidence"]
            )

        log_info(
            f"[API] Candidates probed: {len(candidates)} | "
            f"confirmed surfaces: {confirmed_count} | findings: {len(findings)}"
        )

        return findings
