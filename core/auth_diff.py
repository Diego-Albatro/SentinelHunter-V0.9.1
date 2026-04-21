import difflib
import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qsl, urlencode, urldefrag, urlparse, urlsplit, urlunparse, urlunsplit

from core.features.anomaly_promoter import promote_auth_anomalies
from core.features.idor_detector import (
    detect_idor_candidates,
    extract_object_id_signals,
    normalize_body_for_idor,
)


AUTH_DIFF_STORE_PATH = Path.home() / ".sentinelhunter" / "auth_diff_store.json"
AUTH_BOLA_STRONG_SIMILARITY_MAX = 0.70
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
LOW_SIGNAL_PUBLIC_PATH_TOKENS = (
    "/c/",
    "/pl/",
    "/deals",
    "/category"
)
PUBLIC_PATH_MARKERS = (
    "/c/",
    "/pl/",
    "/deals",
    "/weekly-ad",
    "/gift-registry",
    "/store-locator"
)
TESTED_REQUEST_URL_FIELDS = (
    "request_url",
    "tested_url",
    "replay_url",
    "candidate_url",
    "mutated_url",
    "validation_url",
    "final_url",
)
TESTED_REQUEST_VALUE_FIELDS = (
    "tested_value",
    "candidate_value",
    "mutated_value",
    "validation_value",
    "replay_value",
    "final_value",
    "value",
)
REQUEST_EXAMPLE_URL_RE = re.compile(
    r"(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://[^\s\"'<>]+)"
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
ACCESS_CONTROL_IDENTIFIER_RE = re.compile(
    r"(?i)(?:^|[?&/_-])(?:id|user[_-]?id|account[_-]?id|profile[_-]?id|"
    r"order[_-]?id|basket[_-]?id|address[_-]?id|card[_-]?id|complaint[_-]?id)(?:$|[=/&_-])"
)
OWNERSHIP_CONTENT_HINTS = (
    "user",
    "userid",
    "user_id",
    "account",
    "accountid",
    "account_id",
    "profile",
    "profileid",
    "profile_id",
    "email",
    "address",
    "addressid",
    "address_id",
    "order",
    "orderid",
    "order_id",
    "basket",
    "basketid",
    "basket_id",
    "card",
    "cardid",
    "card_id",
    "complaint",
    "complaintid",
    "complaint_id",
)


def log_info(message):
    logging.getLogger(__name__).info(str(message or ""))


def canonicalize_context_label(label):
    lower_label = str(label or "").strip().lower()

    if lower_label in {"unauth", "unauthenticated"}:
        return "Unauthenticated"

    if lower_label in {"user_a", "user a", "authenticated (user a)"}:
        return "Authenticated (User A)"

    if lower_label in {"user_b", "user b", "authenticated (user b)"}:
        return "Authenticated (User B)"

    return str(label or "Unauthenticated")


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


def _is_authenticated_context(context_label):
    return not _is_unauthenticated_context(context_label)


def _is_server_error(status_code):
    try:
        return int(status_code) >= 500
    except Exception:
        return False


def _is_success_or_redirect(status_code):
    try:
        code = int(status_code)
    except Exception:
        return False

    return 200 <= code < 400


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


def _auth_only_sensitive_keywords(unauth_record, auth_record):
    return sorted(
        set(auth_record.get("sensitive_keywords", []) or [])
        - set(unauth_record.get("sensitive_keywords", []) or [])
    )


def keyword_hits(text):
    lowered = str(text or "").lower()
    return sum(1 for keyword in SENSITIVE_KEYWORDS if keyword in lowered)


def _has_sensitive_response_keywords(*records):
    return any(keyword_hits(_text_lower(record)) > 0 for record in records)


def _is_low_signal_public_path(url):
    lowered_path = (urlparse(str(url or "")).path or "/").lower()
    return any(token in lowered_path for token in LOW_SIGNAL_PUBLIC_PATH_TOKENS)


def _normalize_text(body):
    text = str(body or "")
    return " ".join(text.lower().split())


def _body_length(body):
    return len(str(body or ""))


def _similarity_ratio(a, b):
    return difflib.SequenceMatcher(None, _normalize_text(a), _normalize_text(b)).ratio()


def _record_similarity(left_record, right_record):
    left_body = dict(left_record or {}).get("body") or ""
    right_body = dict(right_record or {}).get("body") or ""
    return _similarity_ratio(left_body, right_body)


def _sample_values(values, limit=5):
    ordered = []
    for value in values:
        if value not in ordered:
            ordered.append(value)
    return ordered[:limit]


def _score_clustered_server_error_anomaly(endpoint_count, has_sensitive_example=False):
    if endpoint_count >= 5:
        return {
            "severity": "high",
            "confidence": 0.95 if has_sensitive_example else 0.92,
            "risk_score": 8.6 if has_sensitive_example else 8.2,
        }
    if endpoint_count >= 2:
        return {
            "severity": "high",
            "confidence": 0.90 if has_sensitive_example else 0.88,
            "risk_score": 8.1 if has_sensitive_example else 7.8,
        }
    return {
        "severity": "medium",
        "confidence": 0.82 if has_sensitive_example else 0.78,
        "risk_score": 6.9 if has_sensitive_example else 6.5,
    }


def _format_client_ready_auth_diff_summary(finding):
    finding = dict(finding or {})
    evidence = str(finding.get("evidence") or "")
    target_url = str(finding.get("url") or "")
    severity = str(finding.get("severity") or "").upper() or "MEDIUM"
    title = str(finding.get("title") or finding.get("type") or "Auth Diff Finding")
    confidence = finding.get("confidence")
    risk_score = finding.get("risk_score")

    summary_lines = [
        f"[{severity}] {title}",
        f"Target: {target_url}",
    ]

    if confidence is not None:
        try:
            summary_lines.append(f"Confidence: {float(confidence):.2f}")
        except Exception:
            summary_lines.append(f"Confidence: {confidence}")

    if risk_score is not None:
        try:
            summary_lines.append(f"Risk Score: {float(risk_score):.1f}")
        except Exception:
            summary_lines.append(f"Risk Score: {risk_score}")

    if evidence:
        summary_lines.append("Summary:")
        summary_lines.append(evidence)

    return "\n".join(summary_lines)


def _contains_sensitive_keywords(body):
    text = _normalize_text(body)
    sensitive_keywords = (
        "account",
        "profile",
        "email",
        "user",
        "order",
        "orders",
        "address",
        "payment",
        "wallet",
        "dashboard",
        "subscription",
        "signin",
        "login"
    )
    return any(keyword in text for keyword in sensitive_keywords)


def _looks_like_public_catalog_path(url):
    path = urlparse(str(url or "")).path.lower()
    return any(marker in path for marker in PUBLIC_PATH_MARKERS)


def _access_control_identifier_context(url, left_body, right_body):
    normalized_url = normalize_url_for_auth(url).lower()
    merged_body = "\n".join(
        part for part in (
            normalize_body_for_idor(left_body),
            normalize_body_for_idor(right_body),
        )
        if part
    )
    signal_data = extract_object_id_signals(merged_body)
    url_identifier = bool(ACCESS_CONTROL_IDENTIFIER_RE.search(normalized_url)) or _is_object_endpoint(url)
    ownership_hits = sorted({
        hint for hint in OWNERSHIP_CONTENT_HINTS
        if hint in merged_body or hint in normalized_url
    })

    return {
        "has_identifier_signal": bool(url_identifier or signal_data.get("field_counts")),
        "field_counts": dict(signal_data.get("field_counts", {}) or {}),
        "unique_values": int(signal_data.get("unique_values", 0) or 0),
        "total_matches": int(signal_data.get("total_matches", 0) or 0),
        "has_multiple_ids": bool(signal_data.get("has_multiple_ids")),
        "ownership_hits": ownership_hits,
        "strong_ownership_signal": bool(ownership_hits),
    }


def _build_titled_finding(vuln_type, title, severity, parameter, url, confidence, risk_score, evidence):
    finding = _build_finding(vuln_type, severity, parameter, url, confidence, risk_score, evidence)
    finding["title"] = title
    return finding


def _classify_access_control_finding(
    url,
    left_context,
    left_record,
    right_context,
    right_record,
    comparison,
    sanity
):
    try:
        left_status = int(left_record.get("status_code"))
        right_status = int(right_record.get("status_code"))
    except Exception:
        return None

    similarity = float(comparison.get("similarity", 1) or 1)
    length_delta = float(comparison.get("length_delta", 0) or 0)
    left_body = left_record.get("body") or ""
    right_body = right_record.get("body") or ""
    left_is_unauth = _is_unauthenticated_context(left_context)
    right_is_unauth = _is_unauthenticated_context(right_context)
    identifier_context = _access_control_identifier_context(url, left_body, right_body)
    identifier_fields = ",".join(sorted(identifier_context.get("field_counts", {}).keys())) or "-"
    health_note = (
        f"Auth context validation: {left_context}={_sanity_label_for_context(left_context, sanity)}; "
        f"{right_context}={_sanity_label_for_context(right_context, sanity)}"
    )
    tested_endpoint = _tested_endpoint_from_records(url, left_record, right_record)

    if similarity > 0.95:
        return None

    if left_is_unauth != right_is_unauth:
        unauth_label, unauth_record = (
            (left_context, left_record) if left_is_unauth else (right_context, right_record)
        )
        auth_label, auth_record = (
            (right_context, right_record) if left_is_unauth else (left_context, left_record)
        )

        try:
            unauth_status = int(unauth_record.get("status_code"))
            auth_status = int(auth_record.get("status_code"))
        except Exception:
            return None

        auth_health = _sanity_label_for_context(auth_label, sanity)
        if auth_health in {"UNSTABLE_AUTH_CONTEXT", "INVALID_AUTH_CONTEXT"}:
            return None

        if unauth_status in {401, 403} and auth_status == 200:
            return {
                "type": "normal_auth_behavior",
                "skip_finding": True,
                "event_label": "NORMAL_AUTH_BEHAVIOR",
            }

        if (
            unauth_status == 200
            and auth_status == 200
            and not _looks_like_public_catalog_path(url)
            and (
                identifier_context.get("has_identifier_signal")
                or _contains_sensitive_keywords(left_body)
                or _contains_sensitive_keywords(right_body)
            )
        ):
            finding = _build_titled_finding(
                "possible_public_data_exposure",
                "Possible Public Data Exposure via auth differential analysis",
                "high",
                f"{unauth_label} vs {auth_label}",
                tested_endpoint,
                0.78 if auth_health == "VALID_AUTH_CONTEXT" else 0.66,
                7.6 if auth_health == "VALID_AUTH_CONTEXT" else 6.8,
                "Unauthenticated and authenticated requests both returned HTTP 200, but the "
                "response content differed materially on a likely user-scoped endpoint. This may "
                "indicate public exposure of protected data.\n"
                + _comparison_evidence(unauth_label, unauth_record, auth_label, auth_record)
                + f"\n{health_note}"
                + f"\nSimilarity: {similarity:.3f}; length delta: {length_delta:.3f}"
                + f"\nIdentifier fields: {identifier_fields}"
            )
            return {
                "type": finding["type"],
                "finding": finding,
                "event_label": "POSSIBLE_PUBLIC_DATA_EXPOSURE",
            }

        return None

    if left_status != 200 or right_status != 200:
        return None

    left_health = _sanity_label_for_context(left_context, sanity)
    right_health = _sanity_label_for_context(right_context, sanity)
    users_distinct = bool(dict(sanity or {}).get("user_a_vs_user_b_distinct"))
    if (
        left_health != "VALID_AUTH_CONTEXT"
        or right_health != "VALID_AUTH_CONTEXT"
        or not users_distinct
    ):
        return None

    if not identifier_context.get("has_identifier_signal"):
        return None

    if _looks_like_public_catalog_path(url) and not identifier_context.get("strong_ownership_signal"):
        return None

    if (
        identifier_context.get("strong_ownership_signal")
        and similarity <= AUTH_BOLA_STRONG_SIMILARITY_MAX
    ):
        finding = _build_titled_finding(
            "confirmed_bola_candidate",
            "Possible BOLA via cross-user object access",
            "critical",
            f"{left_context} vs {right_context}",
            tested_endpoint,
            0.94 if left_health == "VALID_AUTH_CONTEXT" and right_health == "VALID_AUTH_CONTEXT" else 0.84,
            9.5 if left_health == "VALID_AUTH_CONTEXT" and right_health == "VALID_AUTH_CONTEXT" else 8.6,
            "User A and User B both received HTTP 200 for a likely user-scoped object endpoint, "
            "and the returned content differed in ownership-related fields. This suggests broken "
            "object-level authorization may allow access to other users' data.\n"
            + _comparison_evidence(left_context, left_record, right_context, right_record)
            + f"\n{health_note}"
            + f"\nSimilarity: {similarity:.3f}; length delta: {length_delta:.3f}"
            + f"\nIdentifier fields: {identifier_fields}"
            + f"\nOwnership indicators: {', '.join(identifier_context.get('ownership_hits', []) or ['-'])}"
        )
        return {
            "type": finding["type"],
            "finding": finding,
            "event_label": "CONFIRMED_BOLA_CANDIDATE",
        }

    finding = _build_titled_finding(
        "possible_idor",
        "Possible IDOR via cross-user object access",
        "high",
        f"{left_context} vs {right_context}",
        tested_endpoint,
        0.88 if left_health == "VALID_AUTH_CONTEXT" and right_health == "VALID_AUTH_CONTEXT" else 0.76,
        8.4 if left_health == "VALID_AUTH_CONTEXT" and right_health == "VALID_AUTH_CONTEXT" else 7.4,
        "User A and User B both received HTTP 200 for an identifier-bearing endpoint, but the "
        "responses differed materially. This suggests an insecure direct object reference may "
        "expose cross-user data.\n"
        + _comparison_evidence(left_context, left_record, right_context, right_record)
        + f"\n{health_note}"
        + f"\nSimilarity: {similarity:.3f}; length delta: {length_delta:.3f}"
        + f"\nIdentifier fields: {identifier_fields}"
    )
    return {
        "type": finding["type"],
        "finding": finding,
        "event_label": "POSSIBLE_IDOR",
    }


def _classify_auth_diff_pair(url, base_label, base_record, compare_label, compare_record):
    try:
        base_status = int(base_record.get("status_code"))
        compare_status = int(compare_record.get("status_code"))
    except Exception:
        return None

    base_body = base_record.get("body") or ""
    compare_body = compare_record.get("body") or ""
    similarity = _similarity_ratio(base_body, compare_body)
    len_base = _body_length(base_body)
    len_compare = _body_length(compare_body)
    length_delta = abs(len_compare - len_base) / max(max(len_compare, len_base), 1)
    compare_sensitive = _contains_sensitive_keywords(compare_body)
    base_sensitive = _contains_sensitive_keywords(base_body)
    public_catalog = _looks_like_public_catalog_path(url)
    is_root_path = (urlparse(str(url or "")).path or "/") == "/"

    base_is_unauth = _is_unauthenticated_context(base_label)
    compare_is_unauth = _is_unauthenticated_context(compare_label)
    both_authenticated = (not base_is_unauth) and (not compare_is_unauth)

    finding_type = None
    severity = None
    confidence = None
    risk_score = None

    # Dedicated user-state anomaly detector
    if both_authenticated:
        if (
            (_is_server_error(base_status) and _is_success_or_redirect(compare_status))
            or (_is_server_error(compare_status) and _is_success_or_redirect(base_status))
        ):
            if (
                similarity <= 0.20
                or length_delta >= 0.50
                or length_delta >= 0.90
                or similarity <= 0.10
                or base_status != compare_status
            ):
                failing_context = base_label if _is_server_error(base_status) else compare_label
                return {
                    "base_status": base_status,
                    "compare_status": compare_status,
                    "similarity": similarity,
                    "length_delta": length_delta,
                    "finding_type": "user_state_server_error_anomaly",
                    "meaningful_diff": True,
                    "severity": "medium",
                    "confidence": 0.80,
                    "risk_score": 6.8,
                    "failing_context": failing_context
                }

    # Hard suppress public catalog noise for normal 200/200 comparisons
    if public_catalog and base_status == 200 and compare_status == 200 and similarity >= 0.94:
        return {
            "base_status": base_status,
            "compare_status": compare_status,
            "similarity": similarity,
            "length_delta": length_delta,
            "finding_type": None,
            "meaningful_diff": False
        }

    # Hard suppress root path for generic auth findings
    if is_root_path:
        # Only allow server error anomalies
        if not (base_status >= 500 or compare_status >= 500):
            return {
                "base_status": base_status,
                "compare_status": compare_status,
                "similarity": similarity,
                "length_delta": length_delta,
                "finding_type": None,
                "meaningful_diff": False
            }

    # Generic auth/access-control signals only when not dealing with 5xx anomalies
    status_signal = (
        base_status != compare_status
        and not _is_server_error(base_status)
        and not _is_server_error(compare_status)
        and 200 in {base_status, compare_status}
        and any(code in {301, 302, 401, 403} for code in (base_status, compare_status))
    )

    body_signal = (
        base_status == 200
        and compare_status == 200
        and similarity < 0.98
        and length_delta >= 0.05
        and compare_sensitive != base_sensitive
    )

    strong_body_signal = (
        base_status == 200
        and compare_status == 200
        and similarity < 0.90
    )

    if status_signal or body_signal or strong_body_signal:
        finding_type = (
            "possible_auth_bypass"
            if base_is_unauth != compare_is_unauth
            else "possible_access_control_mismatch"
        )
        severity = "high" if (status_signal or similarity < 0.90) else "medium"
        confidence = 0.76 if severity == "high" else 0.64
        risk_score = 8.1 if severity == "high" else 6.4

    return {
        "base_status": base_status,
        "compare_status": compare_status,
        "similarity": similarity,
        "length_delta": length_delta,
        "finding_type": finding_type,
        "meaningful_diff": bool(status_signal or body_signal or strong_body_signal),
        "severity": severity,
        "confidence": confidence,
        "risk_score": risk_score
    }


def is_strong_auth_signal(unauth_record, auth_record, url):
    try:
        unauth_status = int(unauth_record.get("status_code"))
        auth_status = int(auth_record.get("status_code"))
    except Exception:
        return False

    if _is_low_signal_public_path(url):
        return False

    if unauth_status != auth_status:
        return False

    unauth_len = _text_len(unauth_record)
    auth_len = _text_len(auth_record)
    size_diff = abs(auth_len - unauth_len)
    length_delta = _length_delta(unauth_len, auth_len)

    if _auth_only_sensitive_keywords(unauth_record, auth_record):
        return True

    if length_delta >= 0.30 and size_diff >= 300:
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

    if _auth_only_sensitive_keywords(unauth_record, auth_record):
        return True

    if _length_delta(
        auth_record.get("response_length", 0),
        unauth_record.get("response_length", 0)
    ) >= 0.30:
        return True

    return False


def _is_auth_bypass_signal(url, unauth_record, auth_record):
    try:
        unauth_status = int(unauth_record.get("status_code"))
        auth_status = int(auth_record.get("status_code"))
    except Exception:
        return False

    if unauth_status != 200 or auth_status != 200:
        return False

    left_headers = dict(unauth_record.get("key_headers", {}) or {})
    right_headers = dict(auth_record.get("key_headers", {}) or {})

    if left_headers.get("content-type") != right_headers.get("content-type"):
        return False

    unauth_body = unauth_record.get("body")
    auth_body = auth_record.get("body")

    if not str(unauth_body or "") or not str(auth_body or ""):
        return False

    len_unauth = _body_length(unauth_body)
    len_auth = _body_length(auth_body)
    similarity = _similarity_ratio(unauth_body, auth_body)
    auth_has_sensitive = _contains_sensitive_keywords(auth_body)
    unauth_has_sensitive = _contains_sensitive_keywords(unauth_body)
    public_catalog = _looks_like_public_catalog_path(url)

    if public_catalog and similarity >= 0.97:
        return False

    return (
        similarity < 0.98
        and abs(len_auth - len_unauth) / max(len_auth, 1) >= 0.05
        and auth_has_sensitive
        and (auth_has_sensitive != unauth_has_sensitive or similarity < 0.90)
    )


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


def _absolute_http_url(value):
    text = str(value or "").strip()
    if not text:
        return ""

    parsed = urlparse(text)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""

    return text.rstrip("),];")


def _request_example_url(value):
    match = REQUEST_EXAMPLE_URL_RE.search(str(value or ""))
    if not match:
        return ""

    return _absolute_http_url(match.group(1))


def _mapping_value(mapping, fields):
    if not isinstance(mapping, dict):
        return ""

    for field in fields:
        value = mapping.get(field)
        if value not in (None, ""):
            return value

    return ""


def _tested_parameter_name(parameter, evidence, finding):
    for candidate in (
        _mapping_value(evidence, ("parameter", "param", "name")),
        _mapping_value(finding, ("parameter", "param", "name")),
        parameter,
    ):
        text = str(candidate or "").strip()
        if not text:
            continue
        if " vs " in text.lower() or re.search(r"[\s()]", text):
            continue
        return text

    return ""


def _build_tested_url(base_url, param, value):
    try:
        split = urlsplit(str(base_url))
        query = parse_qsl(split.query, keep_blank_values=True)
        query.append((str(param), str(value)))
        return urlunsplit((
            split.scheme,
            split.netloc,
            split.path,
            urlencode(query),
            split.fragment
        ))
    except Exception:
        return str(base_url)


def _append_tested_parameter(endpoint, parameter, value):
    endpoint = _absolute_http_url(endpoint)
    parameter = str(parameter or "").strip()
    if not endpoint or not parameter or value in (None, ""):
        return ""

    parsed = urlparse(endpoint)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if any(str(key or "") == parameter for key, _ in query_pairs):
        return endpoint

    return _build_tested_url(endpoint, parameter, value)


def _strongest_tested_endpoint(url, evidence=None, finding=None, parameter=None):
    evidence = evidence if isinstance(evidence, dict) else {}
    finding = finding if isinstance(finding, dict) else {}

    for source in (finding, evidence):
        candidate = _absolute_http_url(_mapping_value(source, TESTED_REQUEST_URL_FIELDS))
        if candidate:
            return candidate

        candidate = _request_example_url(
            source.get("request_example") or source.get("request")
        )
        if candidate:
            return candidate

    for source in (finding, evidence):
        for field in ("affected_url", "endpoint", "url"):
            candidate = _absolute_http_url(source.get(field))
            if candidate and urlparse(candidate).query:
                return candidate

    base_url = _absolute_http_url(url)
    if base_url and urlparse(base_url).query:
        return base_url

    parameter_name = _tested_parameter_name(parameter, evidence, finding)
    tested_value = _mapping_value(evidence, TESTED_REQUEST_VALUE_FIELDS)
    if tested_value in (None, ""):
        tested_value = _mapping_value(finding, TESTED_REQUEST_VALUE_FIELDS)

    constructed = _append_tested_parameter(base_url, parameter_name, tested_value)
    if constructed:
        return constructed

    return base_url or str(url or "").strip()


def _tested_endpoint_from_records(url, left_record=None, right_record=None):
    left_record = left_record if isinstance(left_record, dict) else {}
    right_record = right_record if isinstance(right_record, dict) else {}
    return _strongest_tested_endpoint(
        url,
        evidence=left_record,
        finding=right_record,
        parameter=(
            left_record.get("parameter")
            or left_record.get("param")
            or right_record.get("parameter")
            or right_record.get("param")
        ),
    )


def _apply_auth_diff_endpoint_fields(finding, endpoint):
    endpoint = _absolute_http_url(endpoint) or str(endpoint or "").strip()
    if not isinstance(finding, dict) or not endpoint:
        return finding

    finding["url"] = endpoint
    finding["affected_url"] = endpoint
    finding["endpoint"] = endpoint
    if "?" in endpoint:
        finding["tested_url"] = endpoint
        finding["request_url"] = endpoint
        finding["final_url"] = endpoint
        finding["validation_url"] = endpoint

    evidence_summary = finding.get("evidence_summary")
    evidence_summary = dict(evidence_summary) if isinstance(evidence_summary, dict) else {}
    evidence_summary["affected_endpoint"] = endpoint
    finding["evidence_summary"] = evidence_summary

    evidence_structured = finding.get("evidence_structured")
    evidence_structured = dict(evidence_structured) if isinstance(evidence_structured, dict) else {}
    evidence_structured["endpoint"] = endpoint
    finding["evidence_structured"] = evidence_structured

    if "?" in endpoint and isinstance(finding.get("evidence"), dict):
        evidence = dict(finding.get("evidence") or {})
        for key in (
            "affected_url",
            "endpoint",
            "tested_url",
            "request_url",
            "final_url",
            "validation_url",
        ):
            evidence[key] = endpoint
        finding["evidence"] = evidence

    return finding


def _patch_auth_diff_finding_model():
    try:
        from core.models import Finding
    except Exception:
        return

    if getattr(Finding, "_auth_diff_tested_url_patch", False):
        return

    original_post_init = Finding.__post_init__
    original_to_dict = Finding.to_dict

    def patched_post_init(self):
        vuln_type = str(getattr(self, "vuln_type", "") or "").lower()
        evidence = getattr(self, "evidence", None)
        parameter = str(getattr(self, "parameter", "") or "").strip()
        tested_value = None

        if vuln_type in {"auth_diff", "confirmed_bola_candidate"} and isinstance(evidence, dict):
            tested_value = (
                evidence.get("tested_value")
                or evidence.get("value")
                or evidence.get("candidate_value")
                or evidence.get("mutated_value")
                or evidence.get("validation_value")
            )

        if parameter and tested_value not in (None, ""):
            tested_url = _build_tested_url(getattr(self, "url", ""), parameter, tested_value)
            if "?" in str(tested_url or ""):
                evidence = dict(evidence or {})
                evidence["tested_url"] = tested_url
                evidence["request_url"] = tested_url
                evidence["affected_url"] = tested_url
                evidence["endpoint"] = tested_url
                evidence["final_url"] = tested_url
                evidence["validation_url"] = tested_url

                object.__setattr__(self, "url", tested_url)
                object.__setattr__(self, "affected_url", tested_url)
                object.__setattr__(self, "endpoint", tested_url)
                object.__setattr__(self, "tested_url", tested_url)
                object.__setattr__(self, "request_url", tested_url)
                object.__setattr__(self, "final_url", tested_url)
                object.__setattr__(self, "validation_url", tested_url)
                object.__setattr__(self, "evidence", evidence)
                object.__setattr__(self, "evidence_summary", {"affected_endpoint": tested_url})
                object.__setattr__(self, "evidence_structured", {"endpoint": tested_url})

        original_post_init(self)

    def patched_to_dict(self):
        data = original_to_dict(self)
        vuln_type = str(data.get("type") or getattr(self, "vuln_type", "") or "").lower()
        if vuln_type not in {"auth_diff", "confirmed_bola_candidate"}:
            return data

        evidence = data.get("evidence") if isinstance(data.get("evidence"), dict) else {}
        tested_url = (
            evidence.get("tested_url")
            or evidence.get("request_url")
            or getattr(self, "tested_url", "")
            or getattr(self, "request_url", "")
            or data.get("url")
        )
        if "?" not in str(tested_url or ""):
            return data

        for key in (
            "url",
            "affected_url",
            "endpoint",
            "tested_url",
            "request_url",
            "final_url",
            "validation_url",
        ):
            data[key] = tested_url

        evidence = dict(evidence)
        evidence["tested_url"] = tested_url
        evidence["request_url"] = tested_url
        data["evidence"] = evidence

        evidence_summary = data.get("evidence_summary")
        evidence_summary = dict(evidence_summary) if isinstance(evidence_summary, dict) else {}
        evidence_summary["affected_endpoint"] = tested_url
        data["evidence_summary"] = evidence_summary

        evidence_structured = data.get("evidence_structured")
        evidence_structured = dict(evidence_structured) if isinstance(evidence_structured, dict) else {}
        evidence_structured["endpoint"] = tested_url
        data["evidence_structured"] = evidence_structured

        return data

    Finding.__post_init__ = patched_post_init
    Finding.to_dict = patched_to_dict
    Finding._auth_diff_tested_url_patch = True


_patch_auth_diff_finding_model()


def _build_finding(vuln_type, severity, parameter, url, confidence, risk_score, evidence):
    finding = {
        "type": vuln_type,
        "severity": severity,
        "parameter": parameter,
        "url": url,
        "confidence": confidence,
        "risk_score": risk_score,
        "evidence": evidence
    }
    endpoint = _strongest_tested_endpoint(
        url,
        evidence=evidence,
        finding=finding,
        parameter=parameter,
    )
    return _apply_auth_diff_endpoint_fields(finding, endpoint)


def build_response_fingerprint(context_label, method, url, response, from_cache=False):
    response = dict(response or {})
    body_text = str(response.get("body", "") or "")
    headers = dict(response.get("headers", {}) or {})
    normalized_url = normalize_url(url)

    fingerprint = {
        "context": str(context_label or "Unauthenticated"),
        "method": str(method or "GET").upper(),
        "url": normalized_url,
        "status_code": response.get("status_code"),
        "body": body_text,
        "response_length": len(body_text),
        "response_hash": _body_hash(body_text),
        "key_headers": _extract_key_headers(headers),
        "sensitive_keywords": _extract_sensitive_keywords(body_text),
        "from_cache": bool(from_cache)
    }
    query_pairs = parse_qsl(urlparse(normalized_url).query, keep_blank_values=True)
    if query_pairs:
        fingerprint["request_url"] = normalized_url
        fingerprint["tested_url"] = normalized_url
        if len(query_pairs) == 1:
            fingerprint["parameter"] = str(query_pairs[0][0])
            fingerprint["tested_value"] = str(query_pairs[0][1])

    return fingerprint


class AuthDiffSession:

    def __init__(self, target, context_label):
        self.target = str(target or "")
        self.context_label = canonicalize_context_label(context_label)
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
        normalized_context_label = canonicalize_context_label(context_label)

        target_entry["contexts"][normalized_context_label] = {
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


def _auth_context_validation_label(metrics, checked_endpoints):
    def _context_has_placeholder_auth(context_label):
        context_name_map = {
            "Authenticated (User A)": "user_a",
            "Authenticated (User B)": "user_b",
        }
        context_name = context_name_map.get(canonicalize_context_label(context_label))
        if not context_name:
            return False

        try:
            profiles = json.loads(os.environ.get("SH_AUTH_CONTEXTS", "{}") or "{}")
        except Exception:
            profiles = {}

        profile = dict(profiles.get(context_name, {}) or {})
        if str(profile.get("_auth_load_state") or "").strip().lower() == "placeholder":
            return True

        placeholder_markers = (
            "YOUR_USER_A_TOKEN",
            "YOUR_USER_B_TOKEN",
            "<TOKEN>",
            "PLACEHOLDER",
            "REPLACE_ME",
        )
        auth_candidates = [str(profile.get("authorization") or "").strip()]
        headers = dict(profile.get("headers", {}) or {})
        for name, value in headers.items():
            if str(name or "").strip().lower() == "authorization":
                auth_candidates.append(str(value or "").strip())

        return any(
            candidate and any(marker.upper() in candidate.upper() for marker in placeholder_markers)
            for candidate in auth_candidates
        )

    protected_success_count = int(metrics.get("protected_success_count", 0) or 0)
    protected_same_as_unauth_count = int(metrics.get("protected_same_as_unauth_count", 0) or 0)
    server_error_count = int(metrics.get("server_error_count", 0) or 0)
    distinct_response_count = int(metrics.get("distinct_response_count", 0) or 0)
    context_label = metrics.get("context_label")

    if _context_has_placeholder_auth(context_label):
        return "MALFORMED_AUTH_CONTEXT"

    if (
        protected_same_as_unauth_count >= max(1, min(2, int(checked_endpoints or 0) or 1))
        and protected_success_count == 0
        and distinct_response_count == 0
    ):
        return "INVALID_AUTH_CONTEXT"

    if server_error_count >= 2:
        return "UNSTABLE_AUTH_CONTEXT"

    if protected_success_count >= 1:
        return "VALID_AUTH_CONTEXT"

    if distinct_response_count >= max(1, min(2, int(checked_endpoints or 0) or 1)) and server_error_count == 0:
        return "VALID_AUTH_CONTEXT"

    return "WEAK_AUTH_CONTEXT"


def _sanity_label_for_context(context_label, sanity):
    canonical = canonicalize_context_label(context_label)

    if canonical == "Authenticated (User A)":
        return str(sanity.get("user_a_classification") or "WEAK_AUTH_CONTEXT")

    if canonical == "Authenticated (User B)":
        return str(sanity.get("user_b_classification") or "WEAK_AUTH_CONTEXT")

    if canonical == "Unauthenticated":
        return "UNAUTHENTICATED_CONTEXT"

    return "WEAK_AUTH_CONTEXT"


def evaluate_auth_context_sanity(prepared_contexts):
    result = {
        "has_unauth": "Unauthenticated" in prepared_contexts,
        "has_user_a": "Authenticated (User A)" in prepared_contexts,
        "has_user_b": "Authenticated (User B)" in prepared_contexts,
        "user_a_distinct": False,
        "user_b_distinct": False,
        "users_distinct_from_each_other": False,
        "user_a_metrics": {
            "context_label": "Authenticated (User A)",
            "protected_success_count": 0,
            "protected_same_as_unauth_count": 0,
            "server_error_count": 0,
            "distinct_response_count": 0,
        },
        "user_b_metrics": {
            "context_label": "Authenticated (User B)",
            "protected_success_count": 0,
            "protected_same_as_unauth_count": 0,
            "server_error_count": 0,
            "distinct_response_count": 0,
        },
        "user_a_classification": "WEAK_AUTH_CONTEXT",
        "user_b_classification": "WEAK_AUTH_CONTEXT",
        "user_a_status": "WEAK_AUTH_CONTEXT",
        "user_b_status": "WEAK_AUTH_CONTEXT",
        "user_a_vs_user_b_distinct": False,
        "checked_endpoints": 0,
        "message": "Auth context sanity could not be determined"
    }

    unauth = dict(prepared_contexts.get("Unauthenticated", {}) or {}).get("snapshots", {}) or {}
    user_a = dict(prepared_contexts.get("Authenticated (User A)", {}) or {}).get("snapshots", {}) or {}
    user_b = dict(prepared_contexts.get("Authenticated (User B)", {}) or {}).get("snapshots", {}) or {}

    candidate_urls = sorted(set(unauth.keys()) | set(user_a.keys()) | set(user_b.keys()))
    distinct_ab_hits = 0

    for url in candidate_urls:
        path = (urlparse(str(url or "")).path or "/").lower()
        if not any(token in path for token in AUTH_SENSITIVE_PATH_TOKENS):
            continue

        result["checked_endpoints"] += 1

        unauth_record = unauth.get(url)
        user_a_record = user_a.get(url)
        user_b_record = user_b.get(url)

        if unauth_record and user_a_record:
            try:
                unauth_status = int(unauth_record.get("status_code"))
                user_a_status = int(user_a_record.get("status_code"))
                if user_a_status >= 500:
                    result["user_a_metrics"]["server_error_count"] += 1

                if user_a_status == 200 and unauth_status in {401, 403}:
                    result["user_a_metrics"]["protected_success_count"] += 1

                a_distinct_signal = False
                if unauth_status != user_a_status:
                    a_distinct_signal = True
                elif _record_similarity(unauth_record, user_a_record) < 0.98:
                    a_distinct_signal = True

                if a_distinct_signal:
                    result["user_a_metrics"]["distinct_response_count"] += 1
                elif _record_similarity(unauth_record, user_a_record) >= 0.98:
                    result["user_a_metrics"]["protected_same_as_unauth_count"] += 1
            except Exception:
                pass

        if unauth_record and user_b_record:
            try:
                unauth_status = int(unauth_record.get("status_code"))
                user_b_status = int(user_b_record.get("status_code"))
                if user_b_status >= 500:
                    result["user_b_metrics"]["server_error_count"] += 1

                if user_b_status == 200 and unauth_status in {401, 403}:
                    result["user_b_metrics"]["protected_success_count"] += 1

                b_distinct_signal = False
                if unauth_status != user_b_status:
                    b_distinct_signal = True
                elif _record_similarity(unauth_record, user_b_record) < 0.98:
                    b_distinct_signal = True

                if b_distinct_signal:
                    result["user_b_metrics"]["distinct_response_count"] += 1
                elif _record_similarity(unauth_record, user_b_record) >= 0.98:
                    result["user_b_metrics"]["protected_same_as_unauth_count"] += 1
            except Exception:
                pass

        if user_a_record and user_b_record:
            try:
                if int(user_a_record.get("status_code")) != int(user_b_record.get("status_code")):
                    distinct_ab_hits += 1
                elif _record_similarity(user_a_record, user_b_record) < 0.98:
                    distinct_ab_hits += 1
            except Exception:
                pass

    result["user_a_distinct"] = (
        int(result["user_a_metrics"]["protected_success_count"] or 0) > 0
        or int(result["user_a_metrics"]["distinct_response_count"] or 0) > 0
    )
    result["user_b_distinct"] = (
        int(result["user_b_metrics"]["protected_success_count"] or 0) > 0
        or int(result["user_b_metrics"]["distinct_response_count"] or 0) > 0
    )
    result["users_distinct_from_each_other"] = distinct_ab_hits > 0
    result["user_a_classification"] = _auth_context_validation_label(
        result["user_a_metrics"],
        result["checked_endpoints"]
    )
    result["user_b_classification"] = _auth_context_validation_label(
        result["user_b_metrics"],
        result["checked_endpoints"]
    )
    result["user_a_status"] = result["user_a_classification"]
    result["user_b_status"] = result["user_b_classification"]
    result["user_a_vs_user_b_distinct"] = result["users_distinct_from_each_other"]
    result["message"] = (
        f"Auth context sanity checked {result['checked_endpoints']} sensitive endpoints | "
        f"user_a={result['user_a_classification']} | "
        f"user_b={result['user_b_classification']} | "
        f"user_a_distinct={result['user_a_distinct']} | "
        f"user_b_distinct={result['user_b_distinct']} | "
        f"user_a_vs_user_b_distinct={result['users_distinct_from_each_other']}"
    )

    return result


def analyze_auth_differences(target, stored_contexts):
    def _captured_at_value(context_data):
        return str(dict(context_data or {}).get("captured_at", "") or "")

    events = []
    log_info("[AUTH_DIFF] Starting auth differential analysis")
    events.append("[AUTH_DIFF] Starting auth differential analysis")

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
    sanity = evaluate_auth_context_sanity(prepared_contexts)
    log_info(f"[AUTH_DIFF] {sanity['message']}")
    events.append(f"[AUTH_DIFF] {sanity['message']}")

    if not available_contexts or len(available_contexts) < 2:
        log_info("[AUTH_DIFF] Skipped: insufficient contexts")
        events.append("[AUTH_DIFF] Skipped: insufficient contexts")
        return {
            "findings": [],
            "events": events,
            "available_contexts": available_contexts,
            "compared_endpoints": 0,
            "message": "Auth differential analysis requires multiple contexts",
            "auth_context_sanity": sanity
        }

    all_urls = sorted({
        snapshot_url
        for context_data in prepared_contexts.values()
        for snapshot_url in dict(context_data.get("snapshots", {}) or {}).keys()
    })

    findings = []
    seen_pairs = set()
    seen_findings = set()
    compared_count = 0
    compared_endpoint_urls = set()
    server_error_anomaly_counts = {}
    server_error_anomaly_urls = {}
    server_error_anomaly_examples = {}
    promotion_records = []
    idor_records = []

    for url in all_urls:
        per_context = {
            context_label: context_data["snapshots"][url]
            for context_label, context_data in prepared_contexts.items()
            if url in context_data.get("snapshots", {})
        }

        if len(per_context) < 2:
            continue

        ordered_contexts = sorted(
            per_context.keys(),
            key=lambda label: (0 if _is_unauthenticated_context(label) else 1, str(label))
        )

        for left_context, right_context in combinations(ordered_contexts, 2):
            if left_context == right_context:
                continue

            left_record = per_context[left_context]
            right_record = per_context[right_context]
            normalized_url = normalize_url_for_auth(url)
            pair_key = (
                normalized_url,
                left_context,
                right_context
            )

            if pair_key in seen_pairs:
                continue

            comparison = _classify_auth_diff_pair(
                url,
                left_context,
                left_record,
                right_context,
                right_record
            )
            if not comparison:
                continue

            access_control_finding = _classify_access_control_finding(
                url,
                left_context,
                left_record,
                right_context,
                right_record,
                comparison,
                sanity
            )
            seen_pairs.add(pair_key)
            if not (
                access_control_finding
                and access_control_finding.get("type") == "normal_auth_behavior"
            ):
                promotion_records.append({
                    "endpoint": normalized_url,
                    "status_a": comparison.get("base_status"),
                    "status_b": comparison.get("compare_status"),
                    "delta": comparison.get("length_delta", 0),
                    "similarity": comparison.get("similarity", 1),
                    "left_context": left_context,
                    "right_context": right_context,
                })
            if {left_context, right_context} == {"Authenticated (User A)", "Authenticated (User B)"}:
                idor_records.append({
                    "url": normalized_url,
                    "context": left_context,
                    "status_code": left_record.get("status_code"),
                    "body": left_record.get("body"),
                    "similarity": comparison.get("similarity", 1),
                    "delta": comparison.get("length_delta", 0),
                    "response": {
                        "status_code": left_record.get("status_code"),
                        "body": left_record.get("body"),
                        "headers": dict(left_record.get("key_headers", {}) or {})
                    }
                })
                idor_records.append({
                    "url": normalized_url,
                    "context": right_context,
                    "status_code": right_record.get("status_code"),
                    "body": right_record.get("body"),
                    "similarity": comparison.get("similarity", 1),
                    "delta": comparison.get("length_delta", 0),
                    "response": {
                        "status_code": right_record.get("status_code"),
                        "body": right_record.get("body"),
                        "headers": dict(right_record.get("key_headers", {}) or {})
                    }
                })
            compared_count += 1
            compared_endpoint_urls.add(normalized_url)
            events.append(
                f"[Auth Diff] {urlparse(url).path or '/'} | "
                f"{left_context} vs {right_context} | "
                f"statuses {comparison['base_status']}/{comparison['compare_status']} | "
                f"similarity {comparison['similarity']:.3f} | "
                f"delta {comparison['length_delta']:.3f}"
                + (
                    f" | -> {access_control_finding['event_label']}"
                    if access_control_finding and access_control_finding.get("event_label")
                    else f" | -> {comparison['finding_type'].upper()}"
                    if comparison["finding_type"] and comparison["finding_type"] != "user_state_server_error_anomaly"
                    else " | compared"
                )
            )

            if access_control_finding:
                if access_control_finding.get("skip_finding"):
                    continue

                access_control_record = dict(access_control_finding.get("finding") or {})
                finding_key = (
                    normalized_url,
                    access_control_record.get("type"),
                    left_context,
                    right_context
                )
                if finding_key in seen_findings:
                    continue

                seen_findings.add(finding_key)
                findings.append(access_control_record)
                report_text = _format_client_ready_auth_diff_summary(access_control_record)
                events.append("[CLIENT REPORT]")
                events.append(report_text)
                log_info("[CLIENT REPORT]")
                log_info(report_text)
                continue

            if not comparison["finding_type"]:
                continue

            if comparison["finding_type"] == "user_state_server_error_anomaly":
                failing_context = comparison.get("failing_context", "-")
                server_error_anomaly_counts[failing_context] = server_error_anomaly_counts.get(failing_context, 0) + 1
                server_error_anomaly_urls.setdefault(failing_context, set()).add(normalized_url)
                server_error_anomaly_examples.setdefault(failing_context, []).append({
                    "url": url,
                    "left_context": left_context,
                    "right_context": right_context,
                    "left_record": left_record,
                    "right_record": right_record,
                    "similarity": comparison["similarity"],
                    "length_delta": comparison["length_delta"]
                })

                # IMPORTANT: DO NOT APPEND FINDINGS HERE
                continue

            if comparison["finding_type"] in {"possible_auth_bypass", "possible_access_control_mismatch"}:
                if not (
                    sanity.get("user_a_distinct") and sanity.get("user_b_distinct")
                ):
                    continue

                left_context_health = _sanity_label_for_context(left_context, sanity)
                right_context_health = _sanity_label_for_context(right_context, sanity)
                noisy_auth_context = any(
                    health in {"UNSTABLE_AUTH_CONTEXT", "WEAK_AUTH_CONTEXT", "INVALID_AUTH_CONTEXT"}
                    for health in (left_context_health, right_context_health)
                )
                if noisy_auth_context:
                    comparison = dict(comparison or {})
                    comparison["severity"] = "medium"
                    comparison["confidence"] = min(float(comparison.get("confidence") or 0.64), 0.52)
                    comparison["risk_score"] = min(float(comparison.get("risk_score") or 6.4), 5.4)
                    comparison["context_health_note"] = (
                        f"Auth context validation: {left_context}={left_context_health}; "
                        f"{right_context}={right_context_health}"
                    )

            finding_key = (
                normalized_url,
                comparison["finding_type"],
                left_context,
                right_context
            )
            if finding_key in seen_findings:
                continue

            seen_findings.add(finding_key)
            tested_endpoint = _tested_endpoint_from_records(url, left_record, right_record)
            findings.append(_build_finding(
                comparison["finding_type"],
                comparison.get("severity") or "medium",
                f"{left_context} vs {right_context}",
                tested_endpoint,
                comparison.get("confidence") or 0.64,
                comparison.get("risk_score") or 6.4,
                "Responses for the same endpoint differed materially across contexts; "
                "authenticated content indicators or status differences suggest possible "
                "access-control inconsistency. Manual validation recommended.\n"
                + _comparison_evidence(
                    left_context,
                    left_record,
                    right_context,
                    right_record
                )
                + (
                    f"\n{comparison['context_health_note']}"
                    if comparison.get("context_health_note")
                    else ""
                )
                + f"\nSimilarity: {comparison['similarity']:.3f}; "
                f"length delta: {comparison['length_delta']:.3f}"
            ))

    target_url = normalize_url(target) or str(target or "")
    for failing_context, affected_urls in server_error_anomaly_urls.items():
        affected_urls_sorted = sorted(affected_urls)
        endpoint_count = len(affected_urls_sorted)
        examples = server_error_anomaly_examples.get(failing_context, [])
        first_example = examples[0] if examples else None
        has_sensitive_example = False

        if first_example:
            left_body = dict(first_example.get("left_record") or {}).get("body") or ""
            right_body = dict(first_example.get("right_record") or {}).get("body") or ""
            has_sensitive_example = (
                _contains_sensitive_keywords(left_body)
                or _contains_sensitive_keywords(right_body)
            )

        cluster_score = _score_clustered_server_error_anomaly(
            endpoint_count,
            has_sensitive_example=has_sensitive_example
        )
        severity = cluster_score["severity"]
        confidence = cluster_score["confidence"]
        risk_score = cluster_score["risk_score"]

        sample_urls = _sample_values(affected_urls_sorted, limit=5)
        sample_urls_text = "\n".join(f"- {u}" for u in sample_urls)

        evidence = (
            "Authenticated contexts behaved inconsistently across multiple endpoints; "
            "one user context triggered server errors while another succeeded, "
            "suggesting a user-state-specific backend logic flaw rather than a normal content difference. "
            "This is a strong anomaly candidate and warrants manual validation.\n"
            f"Failing context: {failing_context}\n"
            f"Affected endpoints: {endpoint_count}\n"
            f"Cluster severity: {severity}\n"
            f"Cluster confidence: {confidence:.2f}\n"
            "Sample endpoints:\n"
            f"{sample_urls_text}"
        )

        if first_example:
            evidence += (
                "\n\nRepresentative comparison:\n"
                + _comparison_evidence(
                    first_example["left_context"],
                    first_example["left_record"],
                    first_example["right_context"],
                    first_example["right_record"]
                )
                + f"\nSimilarity: {first_example['similarity']:.3f}; "
                f"length delta: {first_example['length_delta']:.3f}"
            )

        finding = _build_finding(
            "user_state_server_error_anomaly",
            severity,
            failing_context,
            sample_urls[0] if sample_urls else target_url,
            confidence,
            risk_score,
            evidence
        )
        findings.append(finding)
        report_text = _format_client_ready_auth_diff_summary(finding)
        events.append("[CLIENT REPORT]")
        events.append(report_text)
        log_info("[CLIENT REPORT]")
        log_info(report_text)

    promoted_findings = promote_auth_anomalies(promotion_records)
    for promoted in promoted_findings:
        endpoint = _strongest_tested_endpoint(
            promoted.get("url") or promoted.get("affected_url") or promoted.get("endpoint"),
            evidence=promoted.get("evidence"),
            finding=promoted,
            parameter=promoted.get("parameter"),
        )
        findings.append(_apply_auth_diff_endpoint_fields(promoted, endpoint))

    idor_findings = detect_idor_candidates(idor_records)
    for idor_finding in idor_findings:
        endpoint = _strongest_tested_endpoint(
            idor_finding.get("url") or idor_finding.get("affected_url") or idor_finding.get("endpoint"),
            evidence=idor_finding.get("evidence"),
            finding=idor_finding,
            parameter=idor_finding.get("parameter"),
        )
        findings.append(_apply_auth_diff_endpoint_fields(idor_finding, endpoint))
    log_info(f"[IDOR] Total candidates: {len(idor_findings)}")
    events.append(f"[IDOR] Total candidates: {len(idor_findings)}")

    clustered_anomaly_count = len(server_error_anomaly_urls)
    compared_endpoints = len(compared_endpoint_urls)

    if compared_endpoints > 0:
        log_info(f"[AUTH_DIFF] Compared {compared_count} context pairs")
        log_info(
            f"[AUTH_DIFF] user_state_server_error_anomaly candidates: {sum(server_error_anomaly_counts.values())}"
        )
        log_info(
            f"[AUTH_DIFF] clustered user_state_server_error_anomaly findings: {clustered_anomaly_count}"
        )
        message = (
            f"Auth differential analysis compared {compared_count} "
            f"context pairs across {compared_endpoints} endpoints and {len(available_contexts)} contexts"
        )
        events.append(
            f"[Auth Diff] Compared {compared_count} context pairs "
            f"across {compared_endpoints} endpoints and {len(available_contexts)} contexts"
        )
        events.append(
            f"[AUTH_DIFF] user_state_server_error_anomaly candidates: {sum(server_error_anomaly_counts.values())}"
        )
        events.append(
            f"[AUTH_DIFF] clustered user_state_server_error_anomaly findings: {clustered_anomaly_count}"
        )
        if clustered_anomaly_count > 0:
            events.append(
                f"[CLIENT REPORT] Auth diff produced {clustered_anomaly_count} client-ready clustered finding(s)"
            )
    else:
        log_info("[AUTH_DIFF] No comparable responses found")
        message = "Auth differential analysis found no overlapping endpoint-context pairs to compare"
        events.append("[AUTH_DIFF] No comparable responses found")

    return {
        "findings": findings,
        "events": events,
        "available_contexts": available_contexts,
        "compared_endpoints": compared_endpoints,
        "message": message,
        "auth_context_sanity": sanity
    }
