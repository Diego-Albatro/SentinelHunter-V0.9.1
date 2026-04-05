import difflib
import json
import logging
import re
from typing import Any
from urllib.parse import urlparse


OBJECT_ID_FIELD_PATTERNS = {
    "id": re.compile(r'(?i)["\']?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "userid": re.compile(r'(?i)["\']?user[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "basketid": re.compile(r'(?i)["\']?basket[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "addressid": re.compile(r'(?i)["\']?address[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "cardid": re.compile(r'(?i)["\']?card[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "complaintid": re.compile(r'(?i)["\']?complaint[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "profileid": re.compile(r'(?i)["\']?profile[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "accountid": re.compile(r'(?i)["\']?account[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
    "orderid": re.compile(r'(?i)["\']?order[_-]?id["\']?\s*[:=]\s*["\']?([a-z0-9_-]{1,64})'),
}
RESOURCE_SEGMENTS = {
    "account",
    "accounts",
    "address",
    "addresses",
    "basket",
    "baskets",
    "card",
    "cards",
    "complaint",
    "complaints",
    "order",
    "orders",
    "profile",
    "profiles",
    "user",
    "users",
}
PUBLIC_COLLECTION_TOKENS = (
    "products",
    "challenges",
    "hints",
    "feedbacks",
    "securityquestions",
)
OWNERSHIP_TOKENS = (
    "userid",
    "user_id",
    "basketid",
    "basket_id",
    "addressid",
    "address_id",
    "cardid",
    "card_id",
    "complaintid",
    "complaint_id",
    "profileid",
    "profile_id",
    "accountid",
    "account_id",
    "orderid",
    "order_id",
)


def _log_idor(message: str) -> None:
    logging.getLogger(__name__).info(f"[IDOR] {str(message or '')}")


def normalize_body_for_idor(body: Any) -> str:
    if body is None:
        text = ""
    elif isinstance(body, (dict, list)):
        try:
            text = json.dumps(body, sort_keys=True, separators=(",", ":"))
        except Exception:
            text = str(body)
    else:
        text = str(body)

    return " ".join(text.lower().split())


def extract_object_id_signals(body_text: Any) -> dict[str, Any]:
    normalized = normalize_body_for_idor(body_text)
    field_counts: dict[str, int] = {}
    unique_values = set()
    total_matches = 0

    for field_name, pattern in OBJECT_ID_FIELD_PATTERNS.items():
        matches = pattern.findall(normalized)
        if not matches:
            continue

        field_counts[field_name] = len(matches)
        total_matches += len(matches)
        for value in matches:
            clean_value = str(value or "").strip().lower()
            if clean_value:
                unique_values.add(clean_value)

    return {
        "field_counts": field_counts,
        "unique_values": len(unique_values),
        "total_matches": total_matches,
        "has_multiple_ids": total_matches >= 2 and len(unique_values) >= 2,
    }


def is_api_like_url(url: Any) -> bool:
    path = (urlparse(str(url or "")).path or "/").lower()

    if any(token in path for token in ("/api/", "/rest/", "/v1/", "/v2/")):
        return True

    segments = [segment for segment in path.split("/") if segment]
    return any(segment in RESOURCE_SEGMENTS for segment in segments)


def looks_public_collection(url: Any, body_text: Any) -> bool:
    path = (urlparse(str(url or "")).path or "/").lower()
    body = normalize_body_for_idor(body_text)

    if not any(token in path for token in PUBLIC_COLLECTION_TOKENS):
        return False

    return not any(token in body for token in OWNERSHIP_TOKENS)


def _context_key(label: Any) -> str:
    value = str(label or "").strip().lower()
    if value in {"user a", "authenticated (user a)", "user_a"}:
        return "user_a"
    if value in {"user b", "authenticated (user b)", "user_b"}:
        return "user_b"
    return value


def _record_status(record: dict[str, Any]) -> int | None:
    response = dict(record.get("response") or {})
    try:
        return int(record.get("status_code", response.get("status_code")))
    except Exception:
        return None


def _record_body(record: dict[str, Any]) -> str:
    response = dict(record.get("response") or {})
    return normalize_body_for_idor(record.get("body", response.get("body")))


def _record_similarity(left_record: dict[str, Any], right_record: dict[str, Any]) -> float:
    candidates = [
        left_record.get("similarity"),
        right_record.get("similarity"),
    ]
    for candidate in candidates:
        try:
            return float(candidate)
        except Exception:
            continue

    return difflib.SequenceMatcher(
        None,
        _record_body(left_record),
        _record_body(right_record)
    ).ratio()


def _record_delta(left_record: dict[str, Any], right_record: dict[str, Any]) -> float:
    candidates = [
        left_record.get("delta"),
        right_record.get("delta"),
    ]
    for candidate in candidates:
        try:
            return float(candidate)
        except Exception:
            continue

    left_length = len(_record_body(left_record))
    right_length = len(_record_body(right_record))
    return abs(left_length - right_length) / max(max(left_length, right_length), 1)


def detect_idor_candidates(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, dict[str, Any]]] = {}

    for record in list(records or []):
        if not isinstance(record, dict):
            continue

        url = str(record.get("url") or record.get("endpoint") or "").strip()
        if not url:
            continue

        context_key = _context_key(record.get("context"))
        grouped.setdefault(url, {})[context_key] = dict(record)

    findings = []
    seen_urls = set()

    for url, per_context in grouped.items():
        user_a = per_context.get("user_a")
        user_b = per_context.get("user_b")

        if not user_a or not user_b:
            continue

        status_a = _record_status(user_a)
        status_b = _record_status(user_b)
        if status_a != 200 or status_b != 200:
            continue

        body_a = _record_body(user_a)
        body_b = _record_body(user_b)
        if not body_a or not body_b:
            continue

        similarity = _record_similarity(user_a, user_b)
        delta = _record_delta(user_a, user_b)
        if not (similarity >= 0.95 or delta <= 0.05):
            continue

        if not is_api_like_url(url):
            continue

        left_signals = extract_object_id_signals(body_a)
        right_signals = extract_object_id_signals(body_b)
        total_matches = int(left_signals.get("total_matches", 0)) + int(right_signals.get("total_matches", 0))
        unique_values = int(left_signals.get("unique_values", 0)) + int(right_signals.get("unique_values", 0))
        has_multiple_ids = bool(left_signals.get("has_multiple_ids")) or bool(right_signals.get("has_multiple_ids"))
        if not has_multiple_ids:
            continue

        merged_body = f"{body_a}\n{body_b}"
        strong_ownership = any(token in merged_body for token in OWNERSHIP_TOKENS)
        if looks_public_collection(url, merged_body) and not strong_ownership:
            continue

        if len(merged_body) < 40:
            continue

        confidence = 0.97 if similarity >= 0.99 and delta <= 0.02 and strong_ownership else 0.90
        severity = "High" if similarity >= 0.95 else "Medium"
        field_counts = dict(left_signals.get("field_counts", {}) or {})
        for key, value in dict(right_signals.get("field_counts", {}) or {}).items():
            field_counts[key] = int(field_counts.get(key, 0)) + int(value or 0)

        if url in seen_urls:
            continue
        seen_urls.add(url)

        _log_idor(
            f"Candidate detected on {urlparse(url).path or url} | "
            f"similarity={similarity:.3f} | ids={total_matches} | "
            f"fields={','.join(sorted(field_counts.keys()))}"
        )

        findings.append({
            "type": "idor",
            "severity": severity,
            "url": url,
            "title": "Possible IDOR/BOLA via cross-user identical object response",
            "confidence": confidence,
            "reason": "User A and User B received highly similar successful responses containing multiple object identifiers",
            "evidence": {
                "user_a_status": status_a,
                "user_b_status": status_b,
                "similarity": round(similarity, 3),
                "delta": round(delta, 3),
                "field_counts": field_counts,
                "unique_values": unique_values,
            }
        })

    return findings
