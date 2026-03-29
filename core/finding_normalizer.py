from core.models import Finding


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
        url=obj.get("url"),
        confidence=obj.get("confidence", 0.5),
        risk_score=obj.get("risk_score", 0),
        payload=obj.get("payload"),
        evidence=obj.get("evidence")
    )
