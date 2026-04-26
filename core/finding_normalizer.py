# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# Finding normalization is validated and stable.
# Affected URL preservation finalized.
# Any change must be explicitly approved.
# ==========================================

from urllib.parse import urlsplit

from core.models import Finding


def _safe_dict(value):
    return value if isinstance(value, dict) else {}


def _first_present(*values):
    for value in values:
        if value is not None:
            return value
    return None


def _as_int(value):
    try:
        if value in (None, ""):
            return None
        return int(value)
    except Exception:
        return None


def _is_false(value):
    if isinstance(value, bool):
        return value is False
    return str(value or "").strip().lower() in {"false", "0", "no"}


def _is_weak_auth_state_anomaly(obj):
    if str(obj.get("vuln_type") or obj.get("type") or "").lower() != "auth_state_anomaly":
        return False

    evidence = _safe_dict(obj.get("evidence"))
    evidence_summary = _safe_dict(obj.get("evidence_summary"))
    evidence_structured = _safe_dict(obj.get("evidence_structured"))

    validation_status = str(_first_present(
        obj.get("validation_status"),
        evidence.get("validation_status"),
        evidence_summary.get("validation_status"),
        evidence_structured.get("validation_status"),
        ""
    )).lower()
    auth_context_validation = str(_first_present(
        obj.get("auth_context_validation"),
        evidence.get("auth_context_validation"),
        evidence_summary.get("auth_context_validation"),
        evidence_structured.get("auth_context_validation"),
        ""
    )).lower()

    if validation_status == "validated" or auth_context_validation == "multi_context_auth_observed":
        return False

    status_user_a = _first_present(obj.get("status_user_a"), evidence.get("status_user_a"), evidence_summary.get("status_user_a"), evidence_structured.get("status_user_a"))
    status_user_b = _first_present(obj.get("status_user_b"), evidence.get("status_user_b"), evidence_summary.get("status_user_b"), evidence_structured.get("status_user_b"))
    user_a_length = _as_int(_first_present(obj.get("user_a_length"), evidence.get("user_a_length"), evidence_summary.get("user_a_length"), evidence_structured.get("user_a_length")))
    user_b_length = _as_int(_first_present(obj.get("user_b_length"), evidence.get("user_b_length"), evidence_summary.get("user_b_length"), evidence_structured.get("user_b_length")))
    if status_user_a is not None and status_user_b is not None and (user_a_length or 0) > 0 and (user_b_length or 0) > 0:
        return False

    user_a_context_validation = str(_first_present(obj.get("user_a_context_validation"), evidence.get("user_a_context_validation"), evidence_summary.get("user_a_context_validation"), evidence_structured.get("user_a_context_validation"), "")).lower()
    user_b_context_validation = str(_first_present(obj.get("user_b_context_validation"), evidence.get("user_b_context_validation"), evidence_summary.get("user_b_context_validation"), evidence_structured.get("user_b_context_validation"), "")).lower()
    distinct = _first_present(obj.get("user_a_vs_user_b_distinct"), evidence.get("user_a_vs_user_b_distinct"), evidence_summary.get("user_a_vs_user_b_distinct"), evidence_structured.get("user_a_vs_user_b_distinct"))

    return bool(
        auth_context_validation == "insufficient_or_weak_auth_context"
        or (user_a_context_validation == "weak_auth_context" and user_b_context_validation == "weak_auth_context")
        or _is_false(distinct)
    )


def _mark_non_reportable_weak_auth_anomaly(obj):
    if not _is_weak_auth_state_anomaly(obj):
        return obj

    evidence = dict(_safe_dict(obj.get("evidence")))
    evidence["validation_status"] = "suppressed"
    evidence["reportability"] = "suppressed"
    evidence["suppression_reason"] = "insufficient_or_weak_auth_context"
    obj["evidence"] = evidence
    obj["validation_status"] = "suppressed"
    obj["reportability"] = "suppressed"
    return obj


def _url_specificity_score(value):
    text = str(value or "").strip()
    if not text:
        return (-1, -1, -1, 0)

    try:
        split = urlsplit(text)
        path = split.path or ""
        has_query = 1 if split.query else 0
    except Exception:
        path = text.split("?", 1)[0]
        has_query = 1 if "?" in text else 0

    segments = len([segment for segment in path.split("/") if segment])
    is_specific_path = 0 if path in ("", "/") else 1
    return (is_specific_path, segments, has_query, len(text))


def _finding_url(obj):
    evidence = obj.get("evidence") or {}
    if not isinstance(evidence, dict):
        evidence = {}
    else:
        evidence = dict(evidence)

    evidence_summary = obj.get("evidence_summary") if isinstance(obj.get("evidence_summary"), dict) else {}
    evidence_structured = obj.get("evidence_structured") if isinstance(obj.get("evidence_structured"), dict) else {}

    def add_query_endpoint(key, value):
        current = evidence.get(key)
        if value and "?" in str(value) and not (current and "?" in str(current)):
            evidence[key] = value

    for key in (
        "affected_url",
        "endpoint",
        "tested_url",
        "request_url",
        "final_url",
        "candidate_url",
        "mutated_url",
        "validation_url"
    ):
        add_query_endpoint(key, obj.get(key))

    add_query_endpoint("affected_url", evidence_summary.get("affected_endpoint"))
    add_query_endpoint("endpoint", evidence_summary.get("endpoint"))
    add_query_endpoint("affected_url", evidence_structured.get("affected_endpoint"))
    add_query_endpoint("endpoint", evidence_structured.get("endpoint"))

    # 1. Strongest signals (explicit tested endpoints)
    for key in (
        "affected_url",
        "endpoint",
        "tested_url",
        "request_url",
        "final_url",
        "candidate_url",
        "mutated_url",
        "validation_url"
    ):
        val = evidence.get(key)
        if val and "?" in str(val):
            return val

    # 2. Parse request example
    req = evidence.get("request_example")
    if req and "?" in str(req):
        parts = str(req).split()
        if len(parts) >= 2:
            return parts[1]

    # 3. fallback to obj url only if it contains params
    url = obj.get("url")
    if url and "?" in str(url):
        return url

    # 4. final fallback
    return url


def normalize_finding(obj):

    # Already a Finding object
    if isinstance(obj, Finding):
        evidence = obj.evidence if isinstance(obj.evidence, dict) else {}
        if _is_weak_auth_state_anomaly({
            "vuln_type": obj.vuln_type,
            "evidence": evidence
        }):
            evidence = dict(evidence)
            evidence["validation_status"] = "suppressed"
            evidence["reportability"] = "suppressed"
            evidence["suppression_reason"] = "insufficient_or_weak_auth_context"
            return Finding(
                vuln_type=obj.vuln_type,
                severity=obj.severity,
                parameter=obj.parameter,
                url=obj.url,
                confidence=obj.confidence,
                risk_score=obj.risk_score,
                payload=obj.payload,
                evidence=evidence
            )

        resolved_url = _finding_url({
            "url": obj.url,
            "evidence": evidence
        })

        if resolved_url == obj.url:
            return obj

        return Finding(
            vuln_type=obj.vuln_type,
            severity=obj.severity,
            parameter=obj.parameter,
            url=resolved_url,
            confidence=obj.confidence,
            risk_score=obj.risk_score,
            payload=obj.payload,
            evidence=obj.evidence
        )

    # Ignore non-vulnerability metadata
    if not isinstance(obj, dict):
        return None

    if "type" not in obj:
        return None

    vuln_type = obj.get("type")

    # Ignore discovery metadata
    if vuln_type in [
        "form_discovered",
        "js_endpoint",
        "js_param",
        "js_secret"
    ]:
        return None

    obj = _mark_non_reportable_weak_auth_anomaly(dict(obj))

    return Finding(
        vuln_type=vuln_type,
        severity=obj.get("severity", "info"),
        parameter=obj.get("parameter"),
        url=_finding_url(obj),
        confidence=obj.get("confidence", 0.5),
        risk_score=obj.get("risk_score", 0),
        payload=obj.get("payload"),
        evidence=obj.get("evidence")
    )
