# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# Finding normalization is validated and stable.
# Affected URL preservation finalized.
# Any change must be explicitly approved.
# ==========================================

from urllib.parse import urlsplit

from core.models import Finding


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
        resolved_url = _finding_url({
            "url": obj.url,
            "evidence": obj.evidence if isinstance(obj.evidence, dict) else {}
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
