import hashlib
import json
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qsl, urlencode, urldefrag, urlparse, urlunparse


AUTH_DIFF_STORE_PATH = Path.home() / ".sentinelhunter" / "auth_diff_store.json"
NOISE_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content"
}
KEY_HEADERS = (
    "content-type",
    "location",
    "www-authenticate",
    "cache-control",
    "content-disposition"
)
SENSITIVE_KEYWORDS = (
    "account",
    "email",
    "invoice",
    "order",
    "profile",
    "role",
    "token",
    "transaction",
    "user"
)
SENSITIVE_ENDPOINT_HINTS = (
    "/account",
    "/profile",
    "/user",
    "/users",
    "/order",
    "/orders",
    "/cart",
    "/checkout",
    "/admin",
    "/dashboard",
    "/api"
)
AUTH_SENSITIVE_PATH_TOKENS = (
    "/account",
    "/profile",
    "/dashboard",
    "/order",
    "/orders",
    "/cart",
    "/checkout",
    "/api",
    "/admin",
    "/user",
    "/users"
)
IDENTIFIER_TOKEN_LENGTH = 16
OBJECT_PATH_TOKENS = (
    "user",
    "users",
    "account",
    "accounts",
    "order",
    "orders",
    "invoice",
    "invoices",
    "transaction",
    "transactions",
    "profile",
    "profiles"
)
PRIVILEGED_PATH_TOKENS = (
    "admin",
    "internal",
    "manage",
    "staff",
    "console",
    "dashboard"
)
HIGH_PRIVILEGE_LABEL_TOKENS = (
    "admin",
    "staff",
    "root",
    "super",
    "privileged",
    "high"
)
LOW_PRIVILEGE_LABEL_TOKENS = (
    "user",
    "member",
    "basic",
    "low",
    "guest",
    "unauthenticated"
)


def normalize_url(url):
    if not url:
        return ""

    clean_url, _ = urldefrag(str(url))
    parsed = urlparse(clean_url)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    normalized_query = urlencode(sorted(query_pairs), doseq=True)

    return urlunparse(parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        query=normalized_query,
        fragment=""
    ))


def normalize_url_for_auth(url: str) -> str:
    if not url:
        return ""

    parsed = urlparse(str(url))
    query = parse_qsl(parsed.query, keep_blank_values=True)
    filtered = []

    for key, value in query:
        key_lower = str(key or "").lower()
        if key_lower in NOISE_PARAMS:
            continue
        filtered.append((key, value))

    normalized_query = urlencode(filtered, doseq=True)
    normalized_path = parsed.path or "/"

    return urlunparse((
        parsed.scheme,
        parsed.netloc,
        normalized_path,
        parsed.params,
        normalized_query,
        ""
    ))


def normalize_target_key(target):
    return normalize_url(target)


def _origin_tuple(url):
    parsed = urlparse(str(url or ""))
    return parsed.scheme.lower(), parsed.netloc.lower()


def _same_origin(target, url):
    target_origin = _origin_tuple(target)
    url_origin = _origin_tuple(url)
    return all(target_origin) and target_origin == url_origin


def _body_hash(body_text):
    text = str(body_text or "")
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def _extract_key_headers(headers):
    normalized = {}

    for header_name, header_value in dict(headers or {}).items():
        key = str(header_name or "").strip().lower()
        if key in KEY_HEADERS:
            normalized[key] = str(header_value or "")

    return normalized


def _extract_sensitive_keywords(body_text):
    body_lower = str(body_text or "").lower()
    found = []

    for keyword in SENSITIVE_KEYWORDS:
        if keyword in body_lower:
            found.append(keyword)

    return found


def _length_delta(left_length, right_length):
    baseline = max(int(left_length or 0), int(right_length or 0), 1)
    return abs(int(left_length or 0) - int(right_length or 0)) / baseline


def _is_unauthenticated_context(context_label):
    return str(context_label or "").strip().lower() == "unauthenticated"


def _context_privilege(label):
    lower_label = str(label or "").lower()

    if any(token in lower_label for token in HIGH_PRIVILEGE_LABEL_TOKENS):
        return "high"

    if any(token in lower_label for token in LOW_PRIVILEGE_LABEL_TOKENS):
        return "low"

    return None


def _path_segments(url):
    parsed = urlparse(str(url or ""))
    return [segment for segment in (parsed.path or "").lower().split("/") if segment]


def _looks_like_identifier(segment):
    value = str(segment or "").strip().lower()

    if not value:
        return False

    if value.isdigit():
        return True

    if len(value) >= IDENTIFIER_TOKEN_LENGTH and all(ch in "0123456789abcdef-" for ch in value):
        return True

    return False


def _is_object_endpoint(url):
    segments = _path_segments(url)

    if any(_looks_like_identifier(segment) for segment in segments):
        return True

    return any(segment in OBJECT_PATH_TOKENS for segment in segments)


def _is_privileged_endpoint(url):
    segments = _path_segments(url)
    return any(segment in PRIVILEGED_PATH_TOKENS for segment in segments)


def _is_success_like(status_code):
    try:
        code = int(status_code)
    except Exception:
        return False

    return 200 <= code < 300


def _comparable_status(record):
    try:
        code = int(record.get("status_code"))
    except Exception:
        return False

    return 100 <= code < 500


def _responses_equivalent(left_record, right_record):
    if not _comparable_status(left_record) or not _comparable_status(right_record):
        return False

    if int(left_record.get("status_code")) != int(right_record.get("status_code")):
        return False

    if left_record.get("response_hash") and left_record.get("response_hash") == right_record.get("response_hash"):
        return True

    left_headers = dict(left_record.get("key_headers", {}) or {})
    right_headers = dict(right_record.get("key_headers", {}) or {})

    if left_headers.get("content-type") != right_headers.get("content-type"):
        return False

    if _length_delta(
        left_record.get("response_length", 0),
        right_record.get("response_length", 0)
    ) > 0.20:
        return False

    return set(left_record.get("sensitive_keywords", []) or []) == set(
        right_record.get("sensitive_keywords", []) or []
    )


def _shared_sensitive_keywords(left_record, right_record):
    return sorted(
        set(left_record.get("sensitive_keywords", []) or [])
        & set(right_record.get("sensitive_keywords", []) or [])
    )


def _sensitive_hit_count(record):
    return len(set(record.get("sensitive_keywords", []) or []))


def _is_sensitive_endpoint(url, *records):
    path_l = (urlparse(str(url or "")).path or "/").lower()

    if any(token in path_l for token in SENSITIVE_ENDPOINT_HINTS):
        return True

    for record in records:
        if record and record.get("sensitive_keywords"):
            return True

    return False


def _auth_bypass_base_severity(url):
    path_l = (urlparse(str(url or "")).path or "/").lower()

    if "/cart" in path_l:
        return "medium", 6.4

    if any(token in path_l for token in ("/account", "/order", "/api")):
        return "high", 8.6

    if any(token in path_l for token in ("/user", "/profile", "/dashboard", "/checkout", "/admin")):
        return "high", 8.3

    return None, None


def _text_len(record):
    try:
        return int(dict(record or {}).get("response_length", 0) or 0)
    except Exception:
        return 0


def _text_lower(record):
    keywords = dict(record or {}).get("sensitive_keywords", []) or []
    return " ".join(str(keyword or "") for keyword in keywords).lower()


def keyword_hits(text):
    lowered = str(text or "").lower()
    return sum(1 for keyword in SENSITIVE_KEYWORDS if keyword in lowered)


def _has_sensitive_response_keywords(*records):
    return any(keyword_hits(_text_lower(record)) > 0 for record in records)


def is_strong_auth_signal(unauth_record, auth_record, url):
    try:
        unauth_status = int(unauth_record.get("status_code"))
        auth_status = int(auth_record.get("status_code"))
    except Exception:
        return False

    if unauth_status != auth_status:
        return True

    unauth_len = _text_len(unauth_record)
    auth_len = _text_len(auth_record)
    size_diff = abs(auth_len - unauth_len)

    if size_diff >= 2000:
        return True

    unauth_text = _text_lower(unauth_record)
    auth_text = _text_lower(auth_record)

    if keyword_hits(auth_text) > keyword_hits(unauth_text):
        return True

    if is_sensitive_endpoint(url) and size_diff >= 300:
        return True

    return False


def is_sensitive_endpoint(url):
    lowered = str(url or "").lower()
    return any(hint in lowered for hint in SENSITIVE_ENDPOINT_HINTS)


def _has_meaningful_auth_difference(unauth_record, auth_record, url):
    left_headers = dict(unauth_record.get("key_headers", {}) or {})
    right_headers = dict(auth_record.get("key_headers", {}) or {})

    if left_headers.get("content-type") != right_headers.get("content-type"):
        return False

    if is_strong_auth_signal(unauth_record, auth_record, url):
        return True

    if unauth_record.get("response_hash") == auth_record.get("response_hash"):
        return False

    if abs(_text_len(auth_record) - _text_len(unauth_record)) >= 300:
        return True

    if keyword_hits(_text_lower(auth_record)) != keyword_hits(_text_lower(unauth_record)):
        return True

    return False


def _is_auth_bypass_signal(url, unauth_record, auth_record):
    if not (is_sensitive_endpoint(url) or _has_sensitive_response_keywords(unauth_record, auth_record)):
        return False

    if not (_is_success_like(unauth_record.get("status_code")) and _is_success_like(auth_record.get("status_code"))):
        return False

    return _has_meaningful_auth_difference(unauth_record, auth_record, url)


def _difference_is_meaningful(left_record, right_record):
    if not _comparable_status(left_record) or not _comparable_status(right_record):
        return False

    if int(left_record.get("status_code")) != int(right_record.get("status_code")):
        return True

    if left_record.get("response_hash") == right_record.get("response_hash"):
        return False

    return True


def _short_hash(value):
    return str(value or "")[:12] or "-"


def _comparison_evidence(left_label, left_record, right_label, right_record):
    lines = [
        f"{left_label}: {left_record.get('status_code')} (length {left_record.get('response_length', 0)}, hash {_short_hash(left_record.get('response_hash'))})",
        f"{right_label}: {right_record.get('status_code')} (length {right_record.get('response_length', 0)}, hash {_short_hash(right_record.get('response_hash'))})"
    ]

    keyword_union = sorted(
        set(left_record.get("sensitive_keywords", []) or [])
        | set(right_record.get("sensitive_keywords", []) or [])
    )
    if keyword_union:
        lines.append(f"Sensitive keywords: {', '.join(keyword_union)}")

    return "\n".join(lines)


def _build_finding(vuln_type, severity, parameter, url, confidence, risk_score, evidence):
    return {
        "type": vuln_type,
        "severity": severity,
        "parameter": parameter,
        "url": url,
        "confidence": confidence,
        "risk_score": risk_score,
        "evidence": evidence
    }


def build_response_fingerprint(context_label, method, url, response, from_cache=False):
    response = dict(response or {})
    body_text = str(response.get("body", "") or "")
    headers = dict(response.get("headers", {}) or {})

    return {
        "context": str(context_label or "Unauthenticated"),
        "method": str(method or "GET").upper(),
        "url": normalize_url(url),
        "status_code": response.get("status_code"),
        "response_length": len(body_text),
        "response_hash": _body_hash(body_text),
        "key_headers": _extract_key_headers(headers),
        "sensitive_keywords": _extract_sensitive_keywords(body_text),
        "from_cache": bool(from_cache)
    }


class AuthDiffSession:

    def __init__(self, target, context_label):
        self.target = str(target or "")
        self.context_label = str(context_label or "Unauthenticated")
        self.records = []
        self._lock = Lock()

    def record(self, method, url, response, from_cache=False, **_kwargs):
        if not _same_origin(self.target, url):
            return

        fingerprint = build_response_fingerprint(
            self.context_label,
            method,
            url,
            response,
            from_cache=from_cache
        )

        with self._lock:
            self.records.append(fingerprint)

    @property
    def request_count(self):
        with self._lock:
            return len(self.records)

    def build_snapshots_for_urls(self, urls):
        snapshots = {}
        normalized_urls = [
            normalize_url(url)
            for url in list(urls or [])
            if normalize_url(url)
        ]

        with self._lock:
            records = list(self.records)

        for normalized_url in normalized_urls:
            candidates = [
                record for record in records
                if record.get("url") == normalized_url
                and record.get("method") == "GET"
                and not record.get("from_cache")
            ]

            if not candidates:
                candidates = [
                    record for record in records
                    if record.get("url") == normalized_url
                    and record.get("method") == "GET"
                ]

            if not candidates:
                candidates = [
                    record for record in records
                    if record.get("url") == normalized_url
                ]

            if candidates:
                snapshots[normalized_url] = dict(candidates[-1])

        return snapshots


class AuthDiffStore:

    def __init__(self, path=None):
        self.path = Path(path) if path else AUTH_DIFF_STORE_PATH

    def _empty_store(self):
        return {
            "version": 1,
            "targets": {}
        }

    def load(self):
        if not self.path.exists():
            return self._empty_store()

        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return self._empty_store()

    def _write(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.path.with_suffix(".tmp")
        temp_path.write_text(
            json.dumps(data, indent=2, sort_keys=True),
            encoding="utf-8"
        )
        temp_path.replace(self.path)

    def save_context(self, target, context_label, snapshots, request_count=0):
        store = self.load()
        target_key = normalize_target_key(target)
        target_entry = store["targets"].setdefault(target_key, {"contexts": {}})

        target_entry["contexts"][str(context_label or "Unauthenticated")] = {
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "request_count": int(request_count or 0),
            "snapshots": dict(snapshots or {})
        }

        self._write(store)

    def get_contexts(self, target):
        store = self.load()
        target_key = normalize_target_key(target)
        target_entry = dict((store.get("targets", {}) or {}).get(target_key, {}) or {})
        return dict(target_entry.get("contexts", {}) or {})


def analyze_auth_differences(target, stored_contexts):
    def _captured_at_value(context_data):
        return str(dict(context_data or {}).get("captured_at", "") or "")

    prepared_contexts = {
        context_label: {
            "captured_at": context_data.get("captured_at"),
            "request_count": int(context_data.get("request_count", 0) or 0),
            "snapshots": {
                normalize_url(snapshot_url): snapshot_data
                for snapshot_url, snapshot_data in dict(
                    context_data.get("snapshots", {}) or {}
                ).items()
                if normalize_url(snapshot_url)
            }
        }
        for context_label, context_data in dict(stored_contexts or {}).items()
        if dict(context_data.get("snapshots", {}) or {})
    }
    available_contexts = sorted(prepared_contexts.keys())

    if len(available_contexts) < 2:
        return {
            "findings": [],
            "events": [],
            "available_contexts": available_contexts,
            "compared_endpoints": 0,
            "message": "Auth differential analysis requires multiple contexts"
        }

    active_context_label = max(
        available_contexts,
        key=lambda label: _captured_at_value(prepared_contexts.get(label))
    )
    active_urls = set(
        dict(prepared_contexts.get(active_context_label, {}).get("snapshots", {}) or {}).keys()
    )
    all_urls = sorted(active_urls)

    findings = []
    events = []
    seen_pairs = set()
    seen_findings = set()
    compared_endpoints = 0

    for url in all_urls:
        per_context = {
            context_label: context_data["snapshots"][url]
            for context_label, context_data in prepared_contexts.items()
            if url in context_data.get("snapshots", {})
        }

        if len(per_context) < 2:
            continue

        if not _is_sensitive_endpoint(url, *per_context.values()):
            continue

        compared_endpoints += 1

        unauth_contexts = [
            context_label
            for context_label in per_context
            if _is_unauthenticated_context(context_label)
        ]

        for unauth_context in unauth_contexts:
            unauth_record = per_context[unauth_context]

            for other_context in sorted(per_context.keys()):
                if other_context == unauth_context:
                    continue

                other_record = per_context[other_context]

                if not _is_auth_bypass_signal(url, unauth_record, other_record):
                    continue

                normalized_url = normalize_url_for_auth(url)
                pair_key = (
                    normalized_url,
                    unauth_context,
                    other_context
                )
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)

                strong_signal = is_strong_auth_signal(unauth_record, other_record, url)
                severity = "high" if strong_signal else "medium"
                risk_score = 8.6 if severity == "high" else 6.4

                finding_key = (
                    normalized_url,
                    "auth_bypass",
                    unauth_context,
                    other_context
                )
                if finding_key in seen_findings:
                    continue

                seen_findings.add(finding_key)
                findings.append(_build_finding(
                    "auth_bypass",
                    severity,
                    f"{unauth_context} vs {other_context}",
                    url,
                    0.90,
                    risk_score,
                    _comparison_evidence(
                        unauth_context,
                        unauth_record,
                        other_context,
                        other_record
                    )
                ))
                events.append(
                    f"[Auth Diff] {urlparse(url).path or '/'} | "
                    f"{unauth_context}: {unauth_record.get('status_code')} | "
                    f"{other_context}: {other_record.get('status_code')} | "
                    "-> AUTH BYPASS"
                )

        authenticated_contexts = [
            context_label
            for context_label in per_context
            if not _is_unauthenticated_context(context_label)
        ]

        for left_context, right_context in combinations(authenticated_contexts, 2):
            left_record = per_context[left_context]
            right_record = per_context[right_context]

            if (
                _is_success_like(left_record.get("status_code"))
                and _is_success_like(right_record.get("status_code"))
                and _is_object_endpoint(url)
                and _difference_is_meaningful(left_record, right_record)
            ):
                pair_key = (
                    normalize_url_for_auth(url),
                    left_context,
                    right_context
                )
                finding_key = (
                    normalize_url_for_auth(url),
                    "idor_possible",
                    left_context,
                    right_context
                )
                if pair_key not in seen_pairs and finding_key not in seen_findings:
                    seen_pairs.add(pair_key)
                    seen_findings.add(finding_key)
                    findings.append(_build_finding(
                        "idor_possible",
                        "high",
                        f"{left_context} vs {right_context}",
                        url,
                        0.72,
                        8.1,
                        _comparison_evidence(
                            left_context,
                            left_record,
                            right_context,
                            right_record
                        )
                    ))
                    events.append(
                        f"[Auth Diff] {urlparse(url).path or '/'} | "
                        f"{left_context}: {left_record.get('status_code')} | "
                        f"{right_context}: {right_record.get('status_code')} | "
                        "-> IDOR POSSIBLE"
                    )

            left_privilege = _context_privilege(left_context)
            right_privilege = _context_privilege(right_context)

            if not (
                _is_privileged_endpoint(url)
                and {left_privilege, right_privilege} == {"high", "low"}
                and _is_success_like(left_record.get("status_code"))
                and _is_success_like(right_record.get("status_code"))
                and _responses_equivalent(left_record, right_record)
            ):
                continue

            pair_key = (
                normalize_url_for_auth(url),
                left_context,
                right_context
            )
            finding_key = (
                normalize_url_for_auth(url),
                "privilege_escalation",
                left_context,
                right_context
            )
            if pair_key in seen_pairs or finding_key in seen_findings:
                continue

            seen_pairs.add(pair_key)
            seen_findings.add(finding_key)
            findings.append(_build_finding(
                "privilege_escalation",
                "high",
                f"{left_context} vs {right_context}",
                url,
                0.85,
                8.8,
                _comparison_evidence(
                    left_context,
                    left_record,
                    right_context,
                    right_record
                )
            ))
            events.append(
                f"[Auth Diff] {urlparse(url).path or '/'} | "
                f"{left_context}: {left_record.get('status_code')} | "
                f"{right_context}: {right_record.get('status_code')} | "
                "-> PRIVILEGE ESCALATION"
            )

    message = ""
    if not findings:
        message = "No auth differential findings detected across available contexts"

    return {
        "findings": findings,
        "events": events,
        "available_contexts": available_contexts,
        "compared_endpoints": compared_endpoints,
        "message": message
    }
