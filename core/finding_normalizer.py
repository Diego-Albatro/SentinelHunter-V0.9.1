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
    evidence = obj.get("evidence") if isinstance(obj.get("evidence"), dict) else {}
    evidence_summary = obj.get("evidence_summary") if isinstance(obj.get("evidence_summary"), dict) else {}
    evidence_structured = obj.get("evidence_structured") if isinstance(obj.get("evidence_structured"), dict) else {}
    candidates = []

    for priority, value in (
        (80, obj.get("affected_url")),
        (70, obj.get("endpoint")),
        (65, evidence_summary.get("affected_endpoint")),
        (64, evidence_summary.get("endpoint")),
        (63, evidence_structured.get("affected_endpoint")),
        (62, evidence_structured.get("endpoint")),
        (61, evidence.get("affected_url")),
        (60, evidence.get("affected_endpoint")),
        (59, evidence.get("endpoint")),
        (58, evidence.get("url")),
        (50, obj.get("url")),
    ):
        text = str(value or "").strip()
        if text:
            candidates.append((_url_specificity_score(text), priority, text))

    if candidates:
        return max(candidates, key=lambda item: (item[0], item[1]))[2]

    return obj.get("url")


def normalize_finding(obj):

    # Already a Finding object
    if isinstance(obj, Finding):
        return obj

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
