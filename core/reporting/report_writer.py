# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# Reporting and finding normalization are stable.
# Any change must be explicitly approved.
# ==========================================

# core/reporting/report_writer.py

import os
import json
import html
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from core.reporting.finding_detail_templates import apply_finding_detail_template
from core.report_quality import build_report_quality_context


SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
    "unknown": 5,
}


def _severity_sort_key(severity):
    sev = str(severity or "unknown").lower()
    return (SEVERITY_ORDER.get(sev, 99), sev)


def _finding_sort_key(finding):
    finding_dict = dict(finding or {})

    return (
        _severity_sort_key(finding_dict.get("severity")),
        str(finding_dict.get("vuln_type") or finding_dict.get("type") or "").lower(),
        str(finding_dict.get("affected_url") or finding_dict.get("url") or "").lower(),
        str(finding_dict.get("parameter") or finding_dict.get("location") or "").lower(),
        str(finding_dict.get("title") or "").lower(),
        str(finding_dict.get("payload") or ""),
    )


def _format_display_value(value):
    if value in (None, ""):
        return ""

    if isinstance(value, str):
        return value

    return json.dumps(value, indent=2, ensure_ascii=False)


def _json_safe(value):
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", "replace")
        except Exception:
            return repr(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _finding_location(finding_dict):
    return finding_dict.get("parameter") or ""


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


def _field_value(source, key):
    if isinstance(source, dict):
        return source.get(key)
    return getattr(source, key, None)


def _dict_field(source, key):
    value = _field_value(source, key)
    return value if isinstance(value, dict) else {}


def _auth_safe_dict(value):
    return value if isinstance(value, dict) else {}


def _auth_first_present(*values):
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


def _is_weak_auth_state_anomaly(finding):
    if not isinstance(finding, dict):
        return False

    if str(finding.get("vuln_type") or finding.get("type") or "").lower() != "auth_state_anomaly":
        return False

    evidence = _auth_safe_dict(finding.get("evidence"))
    evidence_summary = _auth_safe_dict(finding.get("evidence_summary"))
    evidence_structured = _auth_safe_dict(finding.get("evidence_structured"))

    validation_status = str(_auth_first_present(
        finding.get("validation_status"),
        evidence.get("validation_status"),
        evidence_summary.get("validation_status"),
        evidence_structured.get("validation_status"),
        ""
    )).lower()
    auth_context_validation = str(_auth_first_present(
        finding.get("auth_context_validation"),
        evidence.get("auth_context_validation"),
        evidence_summary.get("auth_context_validation"),
        evidence_structured.get("auth_context_validation"),
        ""
    )).lower()

    if validation_status == "validated" or auth_context_validation == "multi_context_auth_observed":
        return False

    status_user_a = _auth_first_present(finding.get("status_user_a"), evidence.get("status_user_a"), evidence_summary.get("status_user_a"), evidence_structured.get("status_user_a"))
    status_user_b = _auth_first_present(finding.get("status_user_b"), evidence.get("status_user_b"), evidence_summary.get("status_user_b"), evidence_structured.get("status_user_b"))
    user_a_length = _as_int(_auth_first_present(finding.get("user_a_length"), evidence.get("user_a_length"), evidence_summary.get("user_a_length"), evidence_structured.get("user_a_length")))
    user_b_length = _as_int(_auth_first_present(finding.get("user_b_length"), evidence.get("user_b_length"), evidence_summary.get("user_b_length"), evidence_structured.get("user_b_length")))
    if status_user_a is not None and status_user_b is not None and (user_a_length or 0) > 0 and (user_b_length or 0) > 0:
        return False

    user_a_context_validation = str(_auth_first_present(finding.get("user_a_context_validation"), evidence.get("user_a_context_validation"), evidence_summary.get("user_a_context_validation"), evidence_structured.get("user_a_context_validation"), "")).lower()
    user_b_context_validation = str(_auth_first_present(finding.get("user_b_context_validation"), evidence.get("user_b_context_validation"), evidence_summary.get("user_b_context_validation"), evidence_structured.get("user_b_context_validation"), "")).lower()
    distinct = _auth_first_present(finding.get("user_a_vs_user_b_distinct"), evidence.get("user_a_vs_user_b_distinct"), evidence_summary.get("user_a_vs_user_b_distinct"), evidence_structured.get("user_a_vs_user_b_distinct"))

    return bool(
        auth_context_validation == "insufficient_or_weak_auth_context"
        or (user_a_context_validation == "weak_auth_context" and user_b_context_validation == "weak_auth_context")
        or _is_false(distinct)
    )


def _mark_non_reportable_weak_auth_anomaly(finding):
    if not _is_weak_auth_state_anomaly(finding):
        return finding

    evidence = dict(_auth_safe_dict(finding.get("evidence")))
    evidence["validation_status"] = "suppressed"
    evidence["reportability"] = "suppressed"
    evidence["suppression_reason"] = "insufficient_or_weak_auth_context"
    finding["evidence"] = evidence
    finding["validation_status"] = "suppressed"
    finding["reportability"] = "suppressed"
    return finding


def _preferred_finding_url(finding):
    candidates = []

    def add_candidate(value):
        text = str(value or "").strip()
        if text:
            candidates.append((_url_specificity_score(text), text))

    evidence = _dict_field(finding, "evidence")
    evidence_summary = _dict_field(finding, "evidence_summary")
    evidence_structured = _dict_field(finding, "evidence_structured")

    add_candidate(_field_value(finding, "affected_url"))
    add_candidate(_field_value(finding, "url"))
    add_candidate(_field_value(finding, "endpoint"))
    add_candidate(evidence_structured.get("affected_endpoint"))
    add_candidate(evidence_structured.get("endpoint"))
    add_candidate(evidence_summary.get("affected_endpoint"))
    add_candidate(evidence_summary.get("endpoint"))
    add_candidate(evidence.get("affected_url"))
    add_candidate(evidence.get("affected_endpoint"))
    add_candidate(evidence.get("endpoint"))
    add_candidate(evidence.get("url"))

    if not candidates:
        return ""

    for specificity, text in candidates:
        if specificity[0] > 0 or specificity[2] > 0:
            return text

    return candidates[0][1]


def _finding_to_dict(f):
    """
    Normalizes either:
    - dict findings
    - Finding model instances
    into a single JSON-safe dict shape.
    """
    if f is None:
        return {}

    if isinstance(f, dict):
        vuln_type = f.get("vuln_type") or f.get("type") or "unknown"
        severity = f.get("severity") or "unknown"
        url = _preferred_finding_url(f)
        parameter = f.get("parameter") or ""
        confidence = f.get("confidence")
        risk_score = f.get("risk_score")
        payload = f.get("payload")
        evidence = f.get("evidence") or {}
        title = f.get("title") or vuln_type
        description = f.get("description") or f.get("summary")
        summary = f.get("summary")
        impact = f.get("impact")
        recommendation = f.get("recommendation") or f.get("remediation") or f.get("fix")
        confidence_reason = f.get("confidence_reason") or f.get("confidence_explanation") or f.get("confidence_note")
        owasp = f.get("owasp") or f.get("owasp_category")
        cwe = f.get("cwe")
        request_example = f.get("request_example") or f.get("request")
        response_example = f.get("response_example") or f.get("response")
        reproduction_steps = f.get("reproduction_steps") or f.get("repro_steps")
        method = f.get("method") or f.get("http_method")
        auth_context_validation = f.get("auth_context_validation") or f.get("context_health_note")
        similarity = f.get("similarity")
        length_delta = f.get("length_delta")
        response_hash_a = f.get("response_hash_a")
        response_hash_b = f.get("response_hash_b")
        identifier_fields = f.get("identifier_fields") or []
        ownership_indicators = f.get("ownership_indicators") or []
        validation_status = f.get("validation_status")
        reportability = f.get("reportability")
        status_user_a = f.get("status_user_a")
        status_user_b = f.get("status_user_b")
        user_a_length = f.get("user_a_length")
        user_b_length = f.get("user_b_length")
        user_a_context_validation = f.get("user_a_context_validation")
        user_b_context_validation = f.get("user_b_context_validation")
        user_a_vs_user_b_distinct = f.get("user_a_vs_user_b_distinct")
        if isinstance(reproduction_steps, str):
            steps_lines = [line.strip() for line in reproduction_steps.splitlines() if line.strip()]
            reproduction_steps = steps_lines or [reproduction_steps]
        if reproduction_steps is None:
            reproduction_steps = []
        if not reproduction_steps and method and url:
            reproduction_steps = [f"curl -i -X {str(method).upper()} \"{url}\""]

        evidence_summary = dict(f.get("evidence_summary") or {})
        if not evidence_summary:
            evidence_summary = {
                "status_user_a": status_user_a,
                "status_user_b": status_user_b,
                "user_a_length": user_a_length,
                "user_b_length": user_b_length,
                "similarity": similarity,
                "length_delta": length_delta,
                "identifier_fields": identifier_fields,
                "ownership_indicators": ownership_indicators,
                "auth_context_validation": auth_context_validation,
                "user_a_context_validation": user_a_context_validation,
                "user_b_context_validation": user_b_context_validation,
                "user_a_vs_user_b_distinct": user_a_vs_user_b_distinct,
                "validation_status": validation_status,
                "reportability": reportability,
            }

        vuln_type_lower = str(vuln_type or "").lower()
        title_text = str(title or "")
        description_text = str(description or "")
        summary_text = str(summary or "")
        evidence_text_raw = str(evidence or "")
        is_cross_user = (
            "bola" in vuln_type_lower
            or "idor" in vuln_type_lower
            or "auth_diff" in vuln_type_lower
            or "auth_bypass" in vuln_type_lower
            or "privilege_escalation" in vuln_type_lower
            or "cross-user" in title_text.lower()
            or "cross-user" in description_text.lower()
            or "cross-user" in summary_text.lower()
            or "cross-user" in evidence_text_raw.lower()
        )
        if is_cross_user:
            is_idor = "idor" in vuln_type_lower
            if not url:
                url = f.get("affected_url") or f.get("endpoint") or ""
            if not title:
                title = "Insecure Direct Object Reference (IDOR)" if is_idor else "Broken Object Level Authorization (BOLA)"
            if not severity or str(severity).lower() in ["unknown", "info"]:
                severity = "high" if is_idor else "critical"
            if not description:
                if is_idor:
                    description = "The endpoint appears to allow cross-user access patterns through object identifiers."
                else:
                    description = "The endpoint appears to expose user-scoped objects across different authenticated users."
            if not impact:
                if is_idor:
                    impact = "An authenticated attacker may access or infer resources belonging to another user."
                else:
                    impact = (
                        "An authenticated attacker may access or infer other users' sensitive data by requesting object "
                        "identifiers outside their authorization scope."
                    )
            if not recommendation:
                if is_idor:
                    recommendation = "Validate object ownership on the server side before returning user-scoped objects."
                else:
                    recommendation = (
                        "Enforce server-side object ownership validation and verify that requested resources belong to "
                        "the authenticated user before returning them."
                    )
            if not evidence:
                evidence = {"summary": description or title}
            if not owasp:
                owasp = "OWASP A01: Broken Access Control"
            if not cwe:
                cwe = "CWE-639"

        finding_dict = {
            "vuln_type": vuln_type,
            "severity": severity,
            "url": url,
            "affected_url": url,
            "parameter": parameter,
            "confidence": confidence,
            "risk_score": risk_score,
            "payload": payload,
            "evidence": evidence,
            "title": title,
            "description": description,
            "summary": summary,
            "impact": impact,
            "reproduction_steps": reproduction_steps,
            "request_example": request_example,
            "response_example": response_example,
            "recommendation": recommendation,
            "confidence_reason": confidence_reason,
            "owasp": owasp,
            "cwe": cwe,
            "auth_context_validation": auth_context_validation,
            "similarity": similarity,
            "length_delta": length_delta,
            "response_hash_a": response_hash_a,
            "response_hash_b": response_hash_b,
            "identifier_fields": identifier_fields,
            "ownership_indicators": ownership_indicators,
            "evidence_summary": evidence_summary,
            "validation_status": validation_status,
            "reportability": reportability,
            "status_user_a": status_user_a,
            "status_user_b": status_user_b,
            "user_a_length": user_a_length,
            "user_b_length": user_b_length,
            "user_a_context_validation": user_a_context_validation,
            "user_b_context_validation": user_b_context_validation,
            "user_a_vs_user_b_distinct": user_a_vs_user_b_distinct,
        }
        finding_dict["location"] = _finding_location(finding_dict)
        finding_dict["evidence_text"] = _format_display_value(evidence)
        return finding_dict

    vuln_type = getattr(f, "vuln_type", None) or getattr(f, "type", None) or "unknown"
    severity = getattr(f, "severity", "unknown") or "unknown"
    url = _preferred_finding_url(f)
    parameter = getattr(f, "parameter", "") or ""
    confidence = getattr(f, "confidence", None)
    risk_score = getattr(f, "risk_score", None)
    payload = getattr(f, "payload", None)
    evidence = getattr(f, "evidence", None) or {}
    title = getattr(f, "title", None) or vuln_type
    description = getattr(f, "description", None) or getattr(f, "summary", None)
    summary = getattr(f, "summary", None)
    impact = getattr(f, "impact", None)
    recommendation = getattr(f, "recommendation", None) or getattr(f, "remediation", None) or getattr(f, "fix", None)
    confidence_reason = (
        getattr(f, "confidence_reason", None)
        or getattr(f, "confidence_explanation", None)
        or getattr(f, "confidence_note", None)
    )
    owasp = getattr(f, "owasp", None) or getattr(f, "owasp_category", None)
    cwe = getattr(f, "cwe", None)
    request_example = getattr(f, "request_example", None) or getattr(f, "request", None)
    response_example = getattr(f, "response_example", None) or getattr(f, "response", None)
    reproduction_steps = getattr(f, "reproduction_steps", None) or getattr(f, "repro_steps", None)
    method = getattr(f, "method", None) or getattr(f, "http_method", None)
    auth_context_validation = getattr(f, "auth_context_validation", None) or getattr(f, "context_health_note", None)
    similarity = getattr(f, "similarity", None)
    length_delta = getattr(f, "length_delta", None)
    response_hash_a = getattr(f, "response_hash_a", None)
    response_hash_b = getattr(f, "response_hash_b", None)
    identifier_fields = getattr(f, "identifier_fields", None) or []
    ownership_indicators = getattr(f, "ownership_indicators", None) or []
    validation_status = getattr(f, "validation_status", None)
    reportability = getattr(f, "reportability", None)
    status_user_a = getattr(f, "status_user_a", None)
    status_user_b = getattr(f, "status_user_b", None)
    user_a_length = getattr(f, "user_a_length", None)
    user_b_length = getattr(f, "user_b_length", None)
    user_a_context_validation = getattr(f, "user_a_context_validation", None)
    user_b_context_validation = getattr(f, "user_b_context_validation", None)
    user_a_vs_user_b_distinct = getattr(f, "user_a_vs_user_b_distinct", None)
    if isinstance(reproduction_steps, str):
        steps_lines = [line.strip() for line in reproduction_steps.splitlines() if line.strip()]
        reproduction_steps = steps_lines or [reproduction_steps]
    if reproduction_steps is None:
        reproduction_steps = []
    if not reproduction_steps and method and url:
        reproduction_steps = [f"curl -i -X {str(method).upper()} \"{url}\""]

    evidence_summary = dict(getattr(f, "evidence_summary", None) or {})
    if not evidence_summary:
        evidence_summary = {
            "status_user_a": status_user_a,
            "status_user_b": status_user_b,
            "user_a_length": user_a_length,
            "user_b_length": user_b_length,
            "similarity": similarity,
            "length_delta": length_delta,
            "identifier_fields": identifier_fields,
            "ownership_indicators": ownership_indicators,
            "auth_context_validation": auth_context_validation,
            "user_a_context_validation": user_a_context_validation,
            "user_b_context_validation": user_b_context_validation,
            "user_a_vs_user_b_distinct": user_a_vs_user_b_distinct,
            "validation_status": validation_status,
            "reportability": reportability,
        }

    vuln_type_lower = str(vuln_type or "").lower()
    title_text = str(title or "")
    description_text = str(description or "")
    summary_text = str(summary or "")
    evidence_text_raw = str(evidence or "")
    is_cross_user = (
        "bola" in vuln_type_lower
        or "idor" in vuln_type_lower
        or "auth_diff" in vuln_type_lower
        or "auth_bypass" in vuln_type_lower
        or "privilege_escalation" in vuln_type_lower
        or "cross-user" in title_text.lower()
        or "cross-user" in description_text.lower()
        or "cross-user" in summary_text.lower()
        or "cross-user" in evidence_text_raw.lower()
    )
    if is_cross_user:
        is_idor = "idor" in vuln_type_lower
        if not url:
            url = getattr(f, "affected_url", None) or getattr(f, "endpoint", None) or ""
        if not title:
            if "bola" in vuln_type_lower:
                title = "Broken Object Level Authorization (BOLA)"
            elif "idor" in vuln_type_lower:
                title = "Insecure Direct Object Reference (IDOR)"
            else:
                title = "Broken Object Level Authorization (BOLA)"
        if not description:
            description = "The endpoint appears to expose user-scoped objects across different authenticated users."
        if not impact:
            impact = (
                "An authenticated attacker may access or infer other users' sensitive data by requesting object "
                "identifiers outside their authorization scope."
            )
        if not recommendation:
            recommendation = (
                "Enforce server-side object ownership validation and verify that requested resources belong to "
                "the authenticated user before returning them."
            )
        if not owasp:
            owasp = "OWASP A01: Broken Access Control"
        if not cwe:
            cwe = "CWE-639"

    if not isinstance(evidence, dict):
        evidence = {"raw": str(evidence)}

    finding_dict = {
        "vuln_type": vuln_type,
        "severity": severity,
        "url": url,
        "affected_url": url,
        "parameter": parameter,
        "confidence": confidence,
        "risk_score": risk_score,
        "payload": payload,
        "evidence": evidence,
        "title": title,
        "description": description,
        "summary": summary,
        "impact": impact,
        "reproduction_steps": reproduction_steps,
        "request_example": request_example,
        "response_example": response_example,
        "recommendation": recommendation,
        "confidence_reason": confidence_reason,
        "owasp": owasp,
        "cwe": cwe,
        "auth_context_validation": auth_context_validation,
        "similarity": similarity,
        "length_delta": length_delta,
        "response_hash_a": response_hash_a,
        "response_hash_b": response_hash_b,
        "identifier_fields": identifier_fields,
        "ownership_indicators": ownership_indicators,
        "evidence_summary": evidence_summary,
        "validation_status": validation_status,
        "reportability": reportability,
        "status_user_a": status_user_a,
        "status_user_b": status_user_b,
        "user_a_length": user_a_length,
        "user_b_length": user_b_length,
        "user_a_context_validation": user_a_context_validation,
        "user_b_context_validation": user_b_context_validation,
        "user_a_vs_user_b_distinct": user_a_vs_user_b_distinct,
    }
    finding_dict["location"] = _finding_location(finding_dict)
    finding_dict["evidence_text"] = _format_display_value(evidence)
    return finding_dict


def normalize_findings(findings):
    if not findings:
        return []
    out = []
    for f in findings:
        out.append(_json_safe(_finding_to_dict(f)))

    preferred_endpoints = ["/api/users", "/api/cards", "/api/addresss"]
    primary_index = None
    primary_rank = None

    for idx, finding in enumerate(out):
        vuln_type = str(finding.get("vuln_type") or finding.get("type") or "").lower()
        title = str(finding.get("title") or "").lower()
        summary = str(finding.get("summary") or finding.get("description") or "").lower()
        combined = f"{vuln_type} {title} {summary}"
        if not any(token in combined for token in ["bola", "idor", "auth_diff", "confirmed_bola_candidate", "possible_idor", "cross-user"]):
            continue

        url = (
            str(finding.get("url") or "")
            or str(finding.get("affected_url") or "")
            or str(finding.get("endpoint") or "")
        )
        url_lower = url.lower()
        rank = None
        for i, token in enumerate(preferred_endpoints):
            if token in url_lower:
                rank = i
                break
        if rank is None:
            rank = len(preferred_endpoints) + 1

        if primary_index is None or rank < primary_rank:
            primary_index = idx
            primary_rank = rank

    if primary_index is not None:
        finding = out[primary_index]
        endpoint = (
            finding.get("url")
            or finding.get("affected_url")
            or finding.get("endpoint")
            or ""
        )
        endpoint_text = str(endpoint or "")
        finding["endpoint"] = endpoint_text
        finding["url"] = endpoint_text
        finding["affected_url"] = endpoint_text
        finding["title"] = "Broken Object Level Authorization (BOLA)"
        finding["severity"] = "critical"
        finding["summary"] = "Broken object-level authorization allows authenticated users to access other users’ records."
        finding["business_impact"] = (
            f"An authenticated attacker can access data belonging to other users by requesting identifiers on "
            f"{endpoint_text or 'this endpoint'}, which breaks user isolation and risks exposure of personal, account, "
            f"or payment-related data. This can lead to privacy, compliance, and trust-impacting incidents."
        )
        finding["impact"] = finding.get("business_impact") or finding.get("impact")
        finding["description"] = "The endpoint returns different user-owned data across authenticated users for the same object identifier."
        finding["recommendation"] = (
            "Enforce server-side object ownership checks for every request, validate that the requested resource "
            "belongs to the authenticated user, and add regression tests for cross-user access attempts."
        )
        finding["remediation"] = finding.get("recommendation")
        finding["owasp"] = "OWASP A01: Broken Access Control"
        finding["cwe"] = "CWE-639"
        finding["confidence"] = finding.get("confidence") or 0.85
        finding["reproduction_steps"] = [
            "Authenticate as User A and obtain a valid session/token.",
            f"Request {endpoint_text or 'the endpoint'} with an object identifier owned by User A.",
            "Authenticate as User B with a different session/token.",
            "Request the same endpoint and identifier as User B.",
            "Observe that User B receives User A’s data or a materially different response indicating cross-user access."
        ]
        finding["evidence"] = {
            "endpoint": endpoint_text,
            "parameter": finding.get("parameter"),
            "status_user_a": finding.get("status_user_a"),
            "status_user_b": finding.get("status_user_b"),
            "similarity": finding.get("similarity"),
            "length_delta": finding.get("length_delta"),
            "identifier_fields": finding.get("identifier_fields") or [],
            "ownership_indicators": finding.get("ownership_indicators") or [],
            "auth_context_validation": finding.get("auth_context_validation"),
        }

    return out


def format_auth_finding(finding):
    if not isinstance(finding, dict):
        return finding

    vuln_type = str(finding.get("vuln_type") or finding.get("type") or "").lower()
    title = str(finding.get("title") or "").lower()
    summary = str(finding.get("summary") or finding.get("description") or "").lower()
    combined = f"{vuln_type} {title} {summary}"
    if vuln_type != "confirmed_bola_candidate" and "broken object level authorization" not in title:
        return finding

    raw_evidence = finding.get("evidence")
    evidence = raw_evidence if isinstance(raw_evidence, dict) else {}
    if not evidence and isinstance(raw_evidence, str):
        parsed_evidence = {}
        for line in raw_evidence.splitlines():
            line_text = str(line or "").strip()
            if line_text.startswith("Authenticated (User A):"):
                value_text = line_text.split(":", 1)[1].strip()
                try:
                    parsed_evidence["status_user_a"] = int(value_text.split()[0])
                except Exception:
                    pass
                if "(length " in value_text:
                    try:
                        parsed_evidence["user_a_length"] = int(value_text.split("(length ", 1)[1].split(",", 1)[0])
                    except Exception:
                        pass
            elif line_text.startswith("Authenticated (User B):"):
                value_text = line_text.split(":", 1)[1].strip()
                try:
                    parsed_evidence["status_user_b"] = int(value_text.split()[0])
                except Exception:
                    pass
                if "(length " in value_text:
                    try:
                        parsed_evidence["user_b_length"] = int(value_text.split("(length ", 1)[1].split(",", 1)[0])
                    except Exception:
                        pass
            elif line_text.startswith("Similarity:"):
                value_text = line_text.split(":", 1)[1].strip()
                try:
                    parsed_evidence["similarity"] = float(value_text.split(";", 1)[0])
                except Exception:
                    pass
            elif line_text.startswith("Auth context validation:"):
                parsed_evidence["auth_context_validation"] = "multi_context_auth_observed"

        if (
            parsed_evidence.get("user_a_length") is not None
            and parsed_evidence.get("user_b_length") is not None
        ):
            parsed_evidence["length_delta"] = abs(
                parsed_evidence["user_a_length"] - parsed_evidence["user_b_length"]
            )
            parsed_evidence["length_difference"] = parsed_evidence["length_delta"]

        evidence = parsed_evidence
    tested_value = evidence.get("tested_value")
    status = evidence.get("status") or finding.get("status")
    user_a_status = finding.get("status_user_a")
    user_b_status = finding.get("status_user_b")
    length_difference = evidence.get("length_difference") or evidence.get("len_diff") or evidence.get("length_diff")
    similarity = finding.get("similarity") or evidence.get("similarity")
    length_delta = finding.get("length_delta") or evidence.get("length_delta")

    endpoint_text = str(_preferred_finding_url(finding) or "")
    finding["endpoint"] = endpoint_text
    finding["url"] = endpoint_text
    finding["affected_url"] = endpoint_text

    finding["title"] = "Broken Object Level Authorization (BOLA)"
    finding["severity"] = "Critical"
    finding["summary"] = "The endpoint allows one authenticated user to access data associated with another authenticated user."
    endpoint_lower = endpoint_text.lower()
    if "/api/cards" in endpoint_lower or "/cards" in endpoint_lower:
        finding["business_impact"] = (
            f"An authenticated attacker can access payment or card-related data belonging to other users via the {endpoint_text} "
            "endpoint. This breaks user isolation and may expose financial information, leading to privacy violations, "
            "compliance risks, and loss of user trust."
        )
    elif "/api/address" in endpoint_lower or "/address" in endpoint_lower:
        finding["business_impact"] = (
            f"An authenticated attacker can access address and personal information belonging to other users via the {endpoint_text} "
            "endpoint. This breaks user isolation and may expose sensitive personal data, leading to privacy violations, "
            "compliance risks, and loss of user trust."
        )
    elif "/api/users" in endpoint_lower or "/users" in endpoint_lower:
        finding["business_impact"] = (
            f"An authenticated attacker can access account or profile data belonging to other users via the {endpoint_text} "
            "endpoint. This breaks user isolation and may expose sensitive account information, leading to privacy violations, "
            "compliance risks, and loss of user trust."
        )
    else:
        finding["business_impact"] = (
            f"An authenticated attacker can access sensitive data belonging to other users via the {endpoint_text} endpoint. "
            "This breaks user isolation and may expose personal, account, or financial data, leading to privacy violations, "
            "compliance risks, and loss of user trust."
        )
    user_a_status = finding.get("status_user_a")
    if user_a_status is None:
        user_a_status = evidence.get("status_user_a")
    user_b_status = finding.get("status_user_b")
    if user_b_status is None:
        user_b_status = evidence.get("status_user_b")
    user_a_length = finding.get("user_a_length") or evidence.get("user_a_length")
    user_b_length = finding.get("user_b_length") or evidence.get("user_b_length")
    similarity = finding.get("similarity")
    if similarity is None:
        similarity = evidence.get("similarity")
    length_delta = finding.get("length_delta")
    if length_delta is None:
        length_delta = evidence.get("length_delta")

    parameter = finding.get("parameter") or finding.get("location") or "id"
    endpoint_with_param = endpoint_text
    if tested_value:
        if f"?{parameter}=" not in endpoint_text and f"&{parameter}=" not in endpoint_text:
            separator = "&" if "?" in endpoint_text else "?"
            endpoint_with_param = f"{endpoint_text}{separator}{parameter}={tested_value}"

    user_a_status_text = user_a_status if user_a_status is not None else "unknown"
    user_b_status_text = user_b_status if user_b_status is not None else "unknown"
    user_a_length_text = user_a_length if user_a_length is not None else "unknown"
    user_b_length_text = user_b_length if user_b_length is not None else "unknown"
    length_delta_text = length_delta if length_delta is not None else "unknown"
    similarity_text = similarity if similarity is not None else "unknown"

    finding["request_example"] = (
        f"GET {endpoint_with_param}\n"
        "Authorization: Bearer <USER_A_TOKEN>"
    )
    finding["response_example"] = (
        "User A:\n"
        f"- Status: {user_a_status_text}\n"
        f"- Response length: {user_a_length_text}\n\n"
        "User B:\n"
        f"- Status: {user_b_status_text}\n"
        f"- Response length: {user_b_length_text}\n\n"
        "Comparison:\n"
        f"- Length delta: {length_delta_text}\n"
        f"- Similarity: {similarity_text}"
    )
    reproduction_steps = [
        "Authenticate as User A and capture a valid bearer token (<USER_A_TOKEN>).",
        f"Send a GET request to {endpoint_with_param} using Authorization: Bearer <USER_A_TOKEN>.",
        f"Observe response for User A: Status {user_a_status_text}, Length {user_a_length_text}.",
        "Authenticate as User B and capture a valid bearer token (<USER_B_TOKEN>).",
        f"Send the same GET request to {endpoint_with_param} using Authorization: Bearer <USER_B_TOKEN>.",
        f"Observe response for User B: Status {user_b_status_text}, Length {user_b_length_text}.",
        f"Compare responses: Length delta {length_delta_text}, Similarity {similarity_text}.",
        "If User B accesses data belonging to User A, Broken Object Level Authorization is confirmed."
    ]
    finding["reproduction_steps"] = reproduction_steps
    finding["remediation"] = (
        "Enforce strict server-side authorization checks ensuring users can only access resources they own. "
        "Validate ownership using authenticated identity rather than request parameters."
    )
    finding["recommendation"] = finding.get("remediation")
    finding["owasp"] = finding.get("owasp") or "OWASP A01: Broken Access Control"
    finding["cwe"] = finding.get("cwe") or "CWE-639"

    raw_evidence = finding.get("evidence")

    if isinstance(raw_evidence, dict):
        evidence = raw_evidence
    elif not evidence:
        evidence = {}

    evidence_structured = {
        "endpoint": _preferred_finding_url(finding),
        "tested_value": evidence.get("tested_value"),
        "status": evidence.get("status"),
        "status_user_a": evidence.get("status_user_a"),
        "status_user_b": evidence.get("status_user_b"),
        "user_a_length": evidence.get("user_a_length"),
        "user_b_length": evidence.get("user_b_length"),
        "length_difference": evidence.get("length_difference"),
        "similarity": evidence.get("similarity"),
        "length_delta": evidence.get("length_delta"),
        "identifier_fields": finding.get("identifier_fields") or [],
        "ownership_indicators": finding.get("ownership_indicators") or [],
        "auth_context_validation": evidence.get("auth_context_validation"),
        "difference_detected": True
    }

    raw_evidence = finding.get("evidence")

    if isinstance(raw_evidence, dict):
        evidence = raw_evidence
    elif not evidence:
        evidence = {}

    existing = finding.get("evidence_structured")

    if isinstance(existing, dict):
        existing.update({
            "status_user_a": evidence.get("status_user_a"),
            "status_user_b": evidence.get("status_user_b"),
            "user_a_length": evidence.get("user_a_length"),
            "user_b_length": evidence.get("user_b_length"),
            "length_delta": evidence.get("length_delta"),
            "similarity": evidence.get("similarity"),
            "auth_context_validation": evidence.get("auth_context_validation"),
        })
    else:
        finding["evidence_structured"] = evidence_structured
    finding["evidence"] = finding.get("evidence") or evidence_structured
    return finding


def normalize_findings(findings):
    if not findings:
        return []
    out = []
    for f in findings:
        normalized = _finding_to_dict(f)
        normalized = _mark_non_reportable_weak_auth_anomaly(normalized)
        formatted = format_auth_finding(normalized)
        out.append(_json_safe(formatted))
    return out


def _is_suppressed_report_finding(finding):
    if not isinstance(finding, dict):
        return False

    evidence = finding.get("evidence") or {}
    evidence = evidence if isinstance(evidence, dict) else {}
    status = str(
        finding.get("validation_status")
        or evidence.get("validation_status")
        or ""
    ).lower()
    reportability = str(
        finding.get("reportability")
        or evidence.get("reportability")
        or ""
    ).lower()

    return (
        status == "suppressed"
        or reportability == "suppressed"
        or _is_weak_auth_state_anomaly(finding)
    )


AUTH_DELIVERY_TYPES = {
    "auth_diff",
    "idor",
    "broken_access_control",
    "confirmed_bola_candidate",
    "possible_idor",
    "auth_bypass",
    "privilege_escalation",
}

SENSITIVE_KEY_MARKERS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "session",
    "api_key",
    "apikey",
    "license_key",
    "raw_key",
    "password",
    "credential",
)


def _finding_type(finding):
    return str(finding.get("vuln_type") or finding.get("type") or "").lower()


def _is_auth_delivery_finding(finding):
    finding_type = _finding_type(finding)
    title = str(finding.get("title") or "").lower()
    summary = str(finding.get("summary") or finding.get("description") or "").lower()
    combined = f"{finding_type} {title} {summary}"
    return (
        finding_type in AUTH_DELIVERY_TYPES
        or "broken object level authorization" in combined
        or "bola" in combined
        or "idor" in combined
        or "cross-user" in combined
    )


def _safe_dict(value):
    return value if isinstance(value, dict) else {}


def _is_auth_delivery_context(execution_context):
    context = _safe_dict(execution_context)
    if bool(context.get("bounty_mode")):
        return True
    if context.get("auth_diff_contexts") or context.get("auth_diff_compared_endpoints"):
        return True
    text = json.dumps(context, sort_keys=True).lower() if context else ""
    return any(token in text for token in ("auth_diff", "bola", "idor"))


def _apply_delivery_ready_context(summary, execution_context):
    if _is_auth_delivery_context(execution_context) and int(summary.get("validated_auth_findings") or 0) <= 0:
        summary["delivery_ready"] = False
    discovery_context = _discovery_coverage_context(execution_context)
    if discovery_context.get("discovery_quality") in ("seed_only", "degraded"):
        summary["delivery_ready"] = False
        summary["delivery_ready_reason"] = discovery_context.get("coverage_warning") or "limited discovery coverage"
    auth_context = _auth_preflight_context(execution_context)
    if auth_context.get("auth_quality") in ("none", "weak", "partial"):
        summary["delivery_ready"] = False
        summary["delivery_ready_reason"] = auth_context.get("auth_preflight_recommendation") or "auth preflight not strong"
    return summary


def _auth_preflight_context(execution_context):
    context = _safe_dict(execution_context)
    if not context:
        return {}

    quality = str(context.get("auth_quality") or "").strip().lower()
    passed = context.get("auth_preflight_passed")
    reasons = context.get("auth_preflight_reasons") or context.get("auth_preflight_reason") or []
    if isinstance(reasons, str):
        reasons = [reason.strip() for reason in reasons.split(",") if reason.strip()]
    elif isinstance(reasons, (list, tuple, set)):
        reasons = [str(reason) for reason in reasons if str(reason or "").strip()]
    else:
        reasons = []

    if not any([
        quality,
        passed is not None,
        reasons,
        context.get("authenticated_surface_count") is not None,
        context.get("user_specific_marker_count") is not None,
        context.get("auth_preflight_recommendation"),
    ]):
        return {}

    return {
        "auth_quality": quality or "none",
        "auth_preflight_passed": bool(passed),
        "auth_preflight_reasons": reasons,
        "authenticated_surface_count": context.get("authenticated_surface_count"),
        "user_specific_marker_count": context.get("user_specific_marker_count"),
        "auth_preflight_recommendation": context.get("auth_preflight_recommendation") or "-",
    }


def _discovery_coverage_context(execution_context):
    context = _safe_dict(execution_context)
    if not context:
        return {}

    reasons = context.get("discovery_degraded_reasons") or context.get("degraded_reasons") or []
    if isinstance(reasons, str):
        reasons = [reason.strip() for reason in reasons.split(",") if reason.strip()]
    elif isinstance(reasons, (list, tuple, set)):
        reasons = [str(reason) for reason in reasons if str(reason or "").strip()]
    else:
        reasons = []

    quality = str(context.get("discovery_quality") or "").strip().lower()
    seed_only = bool(
        context.get("seed_only")
        or context.get("discovery_seed_only_fallback")
        or quality == "seed_only"
    )
    degraded = bool(context.get("discovery_degraded") or reasons or quality in ("seed_only", "degraded"))

    if not quality:
        if seed_only:
            quality = "seed_only"
        elif degraded:
            quality = "degraded"

    selected_url_count = _int_or_none(_first_present(context.get("selected_url_count"), context.get("urls_selected")))
    discovered_url_count = _int_or_none(_first_present(context.get("discovered_url_count"), context.get("urls_discovered")))
    requested_url_cap = _int_or_none(_first_present(context.get("requested_url_cap"), context.get("crawl_url_cap")))
    if seed_only:
        selected_url_count = _first_present(selected_url_count, 1)
        discovered_url_count = _first_present(discovered_url_count, 1)
    recovery_sources = context.get("recovery_sources_attempted") or []
    recovery_urls_added = _int_or_none(context.get("recovery_urls_added"))
    if recovery_urls_added is None:
        recovery_urls_added = 0
    coverage_warning = str(context.get("coverage_warning") or "").strip()

    if not any([
        quality,
        degraded,
        selected_url_count is not None,
        discovered_url_count is not None,
        requested_url_cap is not None,
        coverage_warning,
    ]):
        return {}

    if not coverage_warning:
        if degraded and seed_only:
            coverage_warning = "Discovery degraded; only 1 URL discovered; coverage is seed-only"
        elif quality == "seed_only":
            coverage_warning = "only 1 URL discovered; coverage is seed-only"
        elif quality == "degraded":
            coverage_warning = "discovery degraded; URL coverage is incomplete"

    return {
        "discovery_quality": quality or "normal",
        "discovery_degraded": bool(degraded),
        "discovery_degraded_reasons": reasons,
        "discovered_url_count": discovered_url_count,
        "selected_url_count": selected_url_count,
        "requested_url_cap": requested_url_cap,
        "seed_only": bool(seed_only),
        "recovery_sources_attempted": list(recovery_sources) if isinstance(recovery_sources, (list, tuple, set)) else recovery_sources,
        "recovery_urls_added": recovery_urls_added,
        "coverage_warning": coverage_warning,
    }


def _first_present(*values):
    for value in values:
        if value not in (None, ""):
            return value
    return None


def _int_or_none(value):
    if value in (None, ""):
        return None
    try:
        return int(value)
    except Exception:
        return None


def _has_sensitive_key(key):
    key_text = str(key or "").lower()
    return any(marker in key_text for marker in SENSITIVE_KEY_MARKERS)


def _redact_url_secrets(value):
    text = str(value or "")
    if "?" not in text:
        return text

    try:
        split = urlsplit(text)
        pairs = []
        changed = False
        for key, item_value in parse_qsl(split.query, keep_blank_values=True):
            if _has_sensitive_key(key):
                pairs.append((key, "<REDACTED>"))
                changed = True
            else:
                pairs.append((key, item_value))
        if changed:
            return urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs), split.fragment))
    except Exception:
        pass

    return text


def _redact_sensitive_string(value, key_name=""):
    text = str(value or "")
    if "<USER_A_TOKEN>" in text or "<USER_B_TOKEN>" in text:
        return text
    if _has_sensitive_key(key_name):
        return "<REDACTED>"

    redacted_lines = []
    for line in text.splitlines():
        lower_line = line.lower()
        stripped = line.strip()
        if "authorization:" in lower_line and "bearer" in lower_line:
            redacted_lines.append("Authorization: Bearer <REDACTED>")
        elif stripped.lower().startswith("cookie:"):
            redacted_lines.append("Cookie: <REDACTED>")
        elif any(marker in lower_line for marker in ("access_token=", "refresh_token=", "id_token=", "session=", "jwt=", "api_key=", "apikey=")):
            redacted_lines.append("<REDACTED>")
        elif len(stripped) > 80 and any(marker in lower_line for marker in ("eyj", "bearer ", " token", "secret")):
            redacted_lines.append("<REDACTED>")
        else:
            redacted_lines.append(_redact_url_secrets(line))

    return "\n".join(redacted_lines)


def _redact_sensitive(value, key_name=""):
    if isinstance(value, dict):
        return {
            str(key): _redact_sensitive(item_value, key)
            for key, item_value in value.items()
        }
    if isinstance(value, list):
        return [_redact_sensitive(item_value, key_name) for item_value in value]
    if isinstance(value, tuple):
        return [_redact_sensitive(item_value, key_name) for item_value in value]
    if isinstance(value, str):
        return _redact_sensitive_string(value, key_name)
    return value


def _response_delta_fields(finding):
    evidence = _safe_dict(finding.get("evidence"))
    evidence_summary = _safe_dict(finding.get("evidence_summary"))
    evidence_structured = _safe_dict(finding.get("evidence_structured"))

    return {
        "status_user_a": _first_present(
            finding.get("status_user_a"),
            evidence.get("status_user_a"),
            evidence_summary.get("status_user_a"),
            evidence_structured.get("status_user_a"),
        ),
        "status_user_b": _first_present(
            finding.get("status_user_b"),
            evidence.get("status_user_b"),
            evidence_summary.get("status_user_b"),
            evidence_structured.get("status_user_b"),
        ),
        "user_a_length": _first_present(
            finding.get("user_a_length"),
            evidence.get("user_a_length"),
            evidence_summary.get("user_a_length"),
            evidence_structured.get("user_a_length"),
        ),
        "user_b_length": _first_present(
            finding.get("user_b_length"),
            evidence.get("user_b_length"),
            evidence_summary.get("user_b_length"),
            evidence_structured.get("user_b_length"),
        ),
        "length_delta": _first_present(
            finding.get("length_delta"),
            evidence.get("length_delta"),
            evidence.get("length_difference"),
            evidence.get("len_diff"),
            evidence.get("length_diff"),
            evidence_summary.get("length_delta"),
            evidence_summary.get("length_difference"),
            evidence_structured.get("length_delta"),
            evidence_structured.get("length_difference"),
        ),
        "similarity": _first_present(
            finding.get("similarity"),
            evidence.get("similarity"),
            evidence_summary.get("similarity"),
            evidence_structured.get("similarity"),
        ),
    }


def _apply_delivery_evidence_context(finding):
    if not isinstance(finding, dict):
        return finding

    evidence = _safe_dict(finding.get("evidence"))
    evidence_summary = dict(_safe_dict(finding.get("evidence_summary")))
    evidence_structured = dict(_safe_dict(finding.get("evidence_structured")))
    endpoint = str(_preferred_finding_url(finding) or "")
    parameter = finding.get("parameter") or finding.get("location")
    validation_status = _first_present(
        finding.get("validation_status"),
        evidence.get("validation_status"),
        evidence_summary.get("validation_status"),
        evidence_structured.get("validation_status"),
    )
    validation_reason = _first_present(
        finding.get("validation_reason"),
        evidence.get("validation_reason"),
        evidence_summary.get("validation_reason"),
        evidence_structured.get("validation_reason"),
    )
    reportability = _first_present(
        finding.get("reportability"),
        evidence.get("reportability"),
        evidence_summary.get("reportability"),
        evidence_structured.get("reportability"),
    )
    auth_context_validation = _first_present(
        finding.get("auth_context_validation"),
        evidence.get("auth_context_validation"),
        evidence_summary.get("auth_context_validation"),
        evidence_structured.get("auth_context_validation"),
    )
    response_delta = _response_delta_fields(finding)
    request_context = "multi-user authenticated comparison" if _is_auth_delivery_finding(finding) else "validated scanner observation"
    auth_context_relationship = None
    if _is_auth_delivery_finding(finding):
        auth_context_relationship = "Authenticated User A vs Authenticated User B"

    evidence_summary.update({
        "affected_endpoint": endpoint or evidence_summary.get("affected_endpoint"),
        "parameter": parameter or evidence_summary.get("parameter"),
        "request_context": request_context,
        "auth_context_relationship": auth_context_relationship or evidence_summary.get("auth_context_relationship"),
        "auth_context_validation": auth_context_validation,
        "validation_status": validation_status,
        "validation_reason": validation_reason,
        "reportability": reportability,
        "status_user_a": response_delta.get("status_user_a"),
        "status_user_b": response_delta.get("status_user_b"),
        "user_a_length": response_delta.get("user_a_length"),
        "user_b_length": response_delta.get("user_b_length"),
        "length_delta": response_delta.get("length_delta"),
        "similarity": response_delta.get("similarity"),
    })
    evidence_summary = {
        key: value
        for key, value in evidence_summary.items()
        if value not in (None, "")
    }

    evidence_structured.update({
        "endpoint": endpoint or evidence_structured.get("endpoint"),
        "parameter": parameter or evidence_structured.get("parameter"),
        "request_context": request_context,
        "auth_context_relationship": auth_context_relationship or evidence_structured.get("auth_context_relationship"),
        "auth_context_validation": auth_context_validation,
        "validation_status": validation_status,
        "validation_reason": validation_reason,
        "reportability": reportability,
        "status_user_a": response_delta.get("status_user_a"),
        "status_user_b": response_delta.get("status_user_b"),
        "user_a_length": response_delta.get("user_a_length"),
        "user_b_length": response_delta.get("user_b_length"),
        "length_delta": response_delta.get("length_delta"),
        "similarity": response_delta.get("similarity"),
    })
    evidence_structured = {
        key: value
        for key, value in evidence_structured.items()
        if value not in (None, "")
    }

    if endpoint:
        finding["url"] = endpoint
        finding["affected_url"] = endpoint
    finding["evidence_summary"] = _redact_sensitive(evidence_summary, "evidence_summary")
    if evidence_structured:
        finding["evidence_structured"] = _redact_sensitive(evidence_structured, "evidence_structured")
    if finding.get("evidence") is not None:
        finding["evidence"] = _redact_sensitive(finding.get("evidence"), "evidence")
    finding["request_example"] = _redact_sensitive(finding.get("request_example"), "request_example")
    finding["response_example"] = _redact_sensitive(finding.get("response_example"), "response_example")
    finding["reproduction_steps"] = _redact_sensitive(finding.get("reproduction_steps"), "reproduction_steps")
    finding["payload"] = _redact_sensitive(finding.get("payload"), "payload")
    finding["url"] = _redact_url_secrets(finding.get("url") or "")
    finding["affected_url"] = _redact_url_secrets(finding.get("affected_url") or "")
    if finding.get("endpoint"):
        finding["endpoint"] = _redact_url_secrets(finding.get("endpoint") or "")
    finding["evidence_text"] = _format_display_value(finding.get("evidence"))
    return finding


def _remediation_text_for_finding(finding):
    finding_type = _finding_type(finding)
    combined = " ".join([
        finding_type,
        str(finding.get("title") or ""),
        str(finding.get("summary") or ""),
        str(finding.get("description") or ""),
    ]).lower()

    if _is_auth_delivery_finding(finding):
        return (
            "Enforce deny-by-default, server-side authorization for every object access. "
            "Validate that the requested resource belongs to the authenticated user, bind authorization decisions to "
            "server-side identity/session state rather than client-supplied identifiers, and return HTTP 403 for "
            "cross-user access attempts. Add regression tests that replay User A and User B requests against the same "
            "object reference."
        )
    if "privilege" in combined or "role" in combined:
        return (
            "Enforce role and permission checks server-side for each privileged action, deny unauthorized roles by "
            "default, and add tests that verify lower-privileged users cannot reach administrative or elevated paths."
        )
    if "improper_authentication" in combined or "authentication" in combined or "auth_bypass" in combined:
        return (
            "Require authenticated sessions for protected routes, validate session binding on every request, expire "
            "invalid or replayed credentials, and ensure unauthenticated requests receive HTTP 401 or HTTP 403."
        )
    if "sensitive" in combined or "secret" in combined or "information disclosure" in combined:
        return (
            "Minimize data returned by the endpoint, remove secrets and unnecessary personal data from responses, "
            "move sensitive values server-side, and rotate any exposed credentials or tokens."
        )
    return None


def _looks_generic_remediation(value):
    text = str(value or "").strip().lower()
    return not text or text in ("n/a", "none", "fix this", "remediate", "review manually") or len(text) < 30


def _apply_delivery_remediation(finding):
    remediation = _remediation_text_for_finding(finding)
    if not remediation:
        return finding

    if _is_auth_delivery_finding(finding) or _looks_generic_remediation(finding.get("recommendation")):
        finding["recommendation"] = remediation
    if _is_auth_delivery_finding(finding) or _looks_generic_remediation(finding.get("remediation")):
        finding["remediation"] = remediation
    return finding


def _endpoint_with_tested_value(endpoint, parameter, tested_value):
    endpoint_text = str(endpoint or "").strip()
    parameter_text = str(parameter or "id").strip() or "id"
    if not endpoint_text or tested_value in (None, ""):
        return endpoint_text

    if f"?{parameter_text}=" in endpoint_text or f"&{parameter_text}=" in endpoint_text:
        return endpoint_text

    separator = "&" if "?" in endpoint_text else "?"
    return f"{endpoint_text}{separator}{parameter_text}={tested_value}"


def _apply_bounty_poc_context(finding):
    if not isinstance(finding, dict):
        return finding

    evidence = _safe_dict(finding.get("evidence"))
    evidence_summary = dict(_safe_dict(finding.get("evidence_summary")))
    validation_status = str(
        finding.get("validation_status")
        or evidence.get("validation_status")
        or evidence_summary.get("validation_status")
        or ""
    ).lower()
    if validation_status != "validated":
        return finding

    endpoint = _redact_url_secrets(_preferred_finding_url(finding) or "")
    parameter = finding.get("parameter") or finding.get("location") or "id"
    tested_value = _tested_value_for_finding(finding)
    endpoint_with_param = _endpoint_with_tested_value(endpoint, parameter, tested_value)
    response_delta = _response_delta_fields(finding)
    response_summary = {
        "status_user_a": response_delta.get("status_user_a"),
        "status_user_b": response_delta.get("status_user_b"),
        "user_a_length": response_delta.get("user_a_length"),
        "user_b_length": response_delta.get("user_b_length"),
        "length_delta": response_delta.get("length_delta"),
        "similarity": response_delta.get("similarity"),
    }
    response_summary = {
        key: value
        for key, value in response_summary.items()
        if value not in (None, "")
    }

    curl_example = (
        f"curl -i -X GET \"{endpoint_with_param}\" "
        "-H \"Authorization: Bearer <USER_A_TOKEN>\""
    )
    finding["curl_replay_example"] = _redact_sensitive(curl_example, "curl_replay_example")
    finding["bounty_poc"] = _redact_sensitive({
        "submission_mode": "bounty",
        "affected_endpoint": endpoint_with_param,
        "title": finding.get("title"),
        "exploit_scenario": (
            "Replay the same object-reference request as two authorized test users and compare the "
            "server-side authorization result before submitting externally."
        ),
        "minimal_request": finding.get("request_example") or (
            f"GET {endpoint_with_param}\n"
            "Authorization: Bearer <USER_A_TOKEN>"
        ),
        "curl_replay": curl_example,
        "response_comparison": response_summary,
        "reproduction_steps": finding.get("reproduction_steps") or [],
    }, "bounty_poc")

    evidence_summary["submission_mode"] = "bounty"
    evidence_summary["poc_available"] = True
    finding["evidence_summary"] = evidence_summary
    return finding


def _tested_value_for_finding(finding):
    evidence = _safe_dict(finding.get("evidence"))
    evidence_summary = _safe_dict(finding.get("evidence_summary"))
    evidence_structured = _safe_dict(finding.get("evidence_structured"))
    value = _first_present(
        evidence.get("tested_value"),
        evidence.get("value"),
        evidence_summary.get("tested_value"),
        evidence_summary.get("value"),
        evidence_structured.get("tested_value"),
        evidence_structured.get("value"),
        finding.get("payload"),
    )
    if value not in (None, ""):
        return str(value)

    endpoint = str(finding.get("affected_url") or finding.get("url") or "")
    parameter = str(finding.get("parameter") or finding.get("location") or "")
    if not endpoint or not parameter:
        return ""

    try:
        for key, item_value in parse_qsl(urlsplit(endpoint).query, keep_blank_values=True):
            if key.lower() == parameter.lower():
                return str(item_value)
    except Exception:
        return ""
    return ""


def _canonical_endpoint_for_delivery_key(finding):
    endpoint = str(_preferred_finding_url(finding) or "").strip()
    if not endpoint:
        return ""

    try:
        split = urlsplit(endpoint)
        tested_value = _tested_value_for_finding(finding)
        query = ""
        if not tested_value:
            query = urlencode(sorted(parse_qsl(split.query, keep_blank_values=True)))
        return urlunsplit((
            split.scheme.lower(),
            split.netloc.lower(),
            split.path.rstrip("/").lower(),
            query,
            "",
        ))
    except Exception:
        return endpoint.rstrip("/").lower()


def _delivery_validation_reason(finding):
    evidence = _safe_dict(finding.get("evidence"))
    evidence_summary = _safe_dict(finding.get("evidence_summary"))
    evidence_structured = _safe_dict(finding.get("evidence_structured"))
    return _first_present(
        finding.get("validation_reason"),
        evidence.get("validation_reason"),
        evidence_summary.get("validation_reason"),
        evidence_structured.get("validation_reason"),
    )


def _delivery_dedup_key(finding):
    finding_type = _finding_type(finding)
    if _is_auth_delivery_finding(finding):
        family = "auth_access_control"
    else:
        family = finding_type
    return (
        family,
        _canonical_endpoint_for_delivery_key(finding),
        str(finding.get("parameter") or finding.get("location") or "").lower(),
        _tested_value_for_finding(finding).lower(),
        str(_delivery_validation_reason(finding) or "").lower(),
    )


def _finding_quality_sort_key(finding):
    confidence = finding.get("confidence") or 0
    risk_score = finding.get("risk_score") or 0
    try:
        confidence = float(confidence)
    except Exception:
        confidence = 0
    try:
        risk_score = float(risk_score)
    except Exception:
        risk_score = 0

    return (
        _severity_sort_key(finding.get("severity"))[0],
        -risk_score,
        -confidence,
    )


def _merge_duplicate_delivery_finding(existing, candidate):
    winner, duplicate = existing, candidate
    if _finding_quality_sort_key(candidate) < _finding_quality_sort_key(existing):
        winner, duplicate = candidate, existing

    evidence_summary = dict(_safe_dict(winner.get("evidence_summary")))
    duplicate_summary = _safe_dict(duplicate.get("evidence_summary"))
    consolidated_count = int(evidence_summary.get("consolidated_instances") or 1)
    consolidated_count += int(duplicate_summary.get("consolidated_instances") or 1)
    evidence_summary["consolidated_instances"] = consolidated_count

    urls = {
        str(value)
        for value in (
            evidence_summary.get("affected_endpoint"),
            duplicate_summary.get("affected_endpoint"),
            winner.get("affected_url"),
            duplicate.get("affected_url"),
            winner.get("url"),
            duplicate.get("url"),
        )
        if value
    }
    if len(urls) > 1:
        evidence_summary["consolidated_affected_endpoints"] = sorted(urls)

    winner["evidence_summary"] = evidence_summary
    preferred_url = _preferred_finding_url(winner)
    if preferred_url:
        winner["url"] = preferred_url
        winner["affected_url"] = preferred_url
        evidence_summary["affected_endpoint"] = preferred_url
    return winner


def _consolidate_delivery_findings(findings_dicts):
    by_key = {}
    for finding in findings_dicts:
        key = _delivery_dedup_key(finding)
        if key in by_key:
            by_key[key] = _merge_duplicate_delivery_finding(by_key[key], finding)
        else:
            by_key[key] = finding
    return list(by_key.values())


def _prepare_delivery_findings(findings_dicts, bounty_mode=False):
    prepared = []
    for finding in findings_dicts:
        _apply_delivery_evidence_context(finding)
        finding = apply_finding_detail_template(finding)
        _apply_delivery_remediation(finding)
        if bounty_mode:
            _apply_bounty_poc_context(finding)
        prepared.append(finding)
    return _consolidate_delivery_findings(prepared)


def build_summary(findings_dicts):
    """
    Summary counts by severity + type.
    """
    by_sev = {}
    by_type = {}

    validated_findings = 0
    validated_auth_findings = 0
    auth_delivery_present = False

    for f in findings_dicts:
        sev = (f.get("severity") or "unknown").lower()
        typ = (f.get("vuln_type") or "unknown").lower()
        evidence = _safe_dict(f.get("evidence"))
        validation_status = str(
            f.get("validation_status")
            or evidence.get("validation_status")
            or _safe_dict(f.get("evidence_summary")).get("validation_status")
            or ""
        ).lower()

        by_sev[sev] = by_sev.get(sev, 0) + 1
        by_type[typ] = by_type.get(typ, 0) + 1
        if _is_auth_delivery_finding(f):
            auth_delivery_present = True
        if validation_status == "validated":
            validated_findings += 1
            if _is_auth_delivery_finding(f):
                validated_auth_findings += 1

    delivery_ready = validated_findings > 0
    if auth_delivery_present and validated_auth_findings == 0:
        delivery_ready = False

    return {
        "total": len(findings_dicts),
        "by_severity": dict(sorted(by_sev.items(), key=lambda x: (-x[1], x[0]))),
        "by_type": dict(sorted(by_type.items(), key=lambda x: (-x[1], x[0]))),
        "validated_findings": validated_findings,
        "validated_auth_findings": validated_auth_findings,
        "delivery_ready": delivery_ready,
    }


def build_group_indexes(findings_dicts):
    by_severity = {}
    by_type = {}

    for f in findings_dicts:
        finding_index = f.get("index")
        sev = (f.get("severity") or "unknown").lower()
        typ = (f.get("vuln_type") or "unknown").lower()

        by_severity.setdefault(sev, []).append(finding_index)
        by_type.setdefault(typ, []).append(finding_index)

    return {
        "by_severity": dict(sorted(by_severity.items(), key=lambda item: _severity_sort_key(item[0]))),
        "by_type": dict(sorted(by_type.items(), key=lambda item: item[0])),
    }


def _group_findings_by_severity(findings_dicts):
    grouped = {}
    for finding in findings_dicts:
        sev = (finding.get("severity") or "unknown").lower()
        grouped.setdefault(sev, []).append(finding)

    return [
        (severity, grouped[severity])
        for severity in sorted(grouped.keys(), key=_severity_sort_key)
    ]


def _generated_time_metadata():
    generated_utc = datetime.now(timezone.utc)
    generated_local = generated_utc.astimezone()
    generated_at_utc = generated_utc.isoformat().replace("+00:00", "Z")
    timezone_label = generated_local.tzname() or str(generated_local.tzinfo or "")

    return {
        "generated_at": generated_at_utc,
        "generated_at_utc": generated_at_utc,
        "generated_at_local": generated_local.isoformat(),
        "timezone": timezone_label,
    }


def write_json_report(out_dir, scan_id, target, mode, findings, execution_context=None):

    os.makedirs(out_dir, exist_ok=True)

    findings_dicts = [
        finding
        for finding in normalize_findings(findings)
        if not _is_suppressed_report_finding(finding)
    ]
    for f in findings_dicts:

        vuln_type = str(f.get("vuln_type") or f.get("type") or "").lower()

        if vuln_type in ("auth_diff", "idor"):

            evidence = f.get("evidence") or {}
            length_diff = 0

            if isinstance(evidence, dict):
                length_diff = (
                    evidence.get("length_difference")
                    or evidence.get("len_diff")
                    or evidence.get("length_diff")
                    or 0
                )

            if length_diff < 1000:
                f["severity"] = "High"
                f["title"] = "Potential Broken Object Level Authorization (BOLA / IDOR)"
            else:
                f["severity"] = "Critical"
                f["title"] = "Broken Object Level Authorization (BOLA)"

    execution_context = _redact_sensitive(_safe_dict(execution_context), "execution_context")
    bounty_mode = bool(execution_context.get("bounty_mode"))
    findings_dicts = _prepare_delivery_findings(findings_dicts, bounty_mode=bounty_mode)
    findings_dicts = sorted(findings_dicts, key=_finding_sort_key)

    for index, finding in enumerate(findings_dicts, start=1):
        finding["index"] = index
    summary = build_summary(findings_dicts)
    summary = _apply_delivery_ready_context(summary, execution_context)
    finding_groups = build_group_indexes(findings_dicts)
    generated_time = _generated_time_metadata()
    discovery_context = _discovery_coverage_context(execution_context)
    auth_context = _auth_preflight_context(execution_context)
    quality_metadata = dict(execution_context or {})
    quality_metadata.update(summary)
    if discovery_context:
        quality_metadata.update(discovery_context)
    if auth_context:
        quality_metadata.update(auth_context)
    quality_context = build_report_quality_context(quality_metadata, findings_dicts)

    payload = {
        "scan_id": scan_id,
        "target": target,
        "mode": mode,
        "generated_at": generated_time["generated_at"],
        "generated_at_utc": generated_time["generated_at_utc"],
        "generated_at_local": generated_time["generated_at_local"],
        "timezone": generated_time["timezone"],
        "summary": summary,
        "finding_groups": finding_groups,
        "findings": findings_dicts,
    }
    duration_seconds = execution_context.get("scan_duration_seconds", execution_context.get("duration_seconds"))
    if duration_seconds is not None:
        payload["scan_duration_seconds"] = duration_seconds
    if discovery_context:
        payload.update(discovery_context)
    if auth_context:
        payload.update(auth_context)
    if quality_context:
        payload.update(quality_context)
    if execution_context:
        payload["execution_context"] = execution_context

    path = os.path.join(out_dir, f"report_{scan_id}.json")

    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return path


def write_html_report(out_dir, scan_id, target, mode, findings, execution_context=None):

    os.makedirs(out_dir, exist_ok=True)

    findings_dicts = [
        finding
        for finding in normalize_findings(findings)
        if not _is_suppressed_report_finding(finding)
    ]
    for f in findings_dicts:

        vuln_type = str(f.get("vuln_type") or f.get("type") or "").lower()

        if vuln_type in ("auth_diff", "idor"):

            evidence = f.get("evidence") or {}
            length_diff = 0

            if isinstance(evidence, dict):
                length_diff = (
                    evidence.get("length_difference")
                    or evidence.get("len_diff")
                    or evidence.get("length_diff")
                    or 0
                )

            if length_diff < 1000:
                f["severity"] = "High"
                f["title"] = "Potential Broken Object Level Authorization (BOLA / IDOR)"
            else:
                f["severity"] = "Critical"
                f["title"] = "Broken Object Level Authorization (BOLA)"

    execution_context = _redact_sensitive(_safe_dict(execution_context), "execution_context")
    bounty_mode = bool(execution_context.get("bounty_mode"))
    findings_dicts = _prepare_delivery_findings(findings_dicts, bounty_mode=bounty_mode)
    findings_dicts = sorted(findings_dicts, key=_finding_sort_key)

    for index, finding in enumerate(findings_dicts, start=1):
        finding["index"] = index
    summary = build_summary(findings_dicts)
    summary = _apply_delivery_ready_context(summary, execution_context)
    grouped_findings = _group_findings_by_severity(findings_dicts)
    generated_time = _generated_time_metadata()
    generated_at_utc = generated_time["generated_at_utc"]
    generated_at_local = generated_time["generated_at_local"]
    generated_timezone = generated_time["timezone"]

    def esc(x):
        return html.escape("" if x is None else str(x))

    sev_lines = "".join(
        f"<li><b>{esc(k)}</b>: {esc(v)}</li>"
        for k, v in (summary.get("by_severity") or {}).items()
    )

    type_lines = "".join(
        f"<li><b>{esc(k)}</b>: {esc(v)}</li>"
        for k, v in (summary.get("by_type") or {}).items()
    )

    delivery_lines = "".join([
        f"<li><b>Validated findings</b>: {esc(summary.get('validated_findings'))}</li>",
        f"<li><b>Validated auth findings</b>: {esc(summary.get('validated_auth_findings'))}</li>",
        f"<li><b>Delivery ready</b>: {esc(summary.get('delivery_ready'))}</li>",
    ])
    discovery_context = _discovery_coverage_context(execution_context)
    auth_context = _auth_preflight_context(execution_context)
    quality_metadata = dict(execution_context or {})
    quality_metadata.update(summary)
    if discovery_context:
        quality_metadata.update(discovery_context)
    if auth_context:
        quality_metadata.update(auth_context)
    quality_context = build_report_quality_context(quality_metadata, findings_dicts)
    auth_reasons = auth_context.get("auth_preflight_reasons") or []
    if isinstance(auth_reasons, (list, tuple)):
        auth_reasons = ", ".join(str(reason) for reason in auth_reasons)
    auth_lines = ""
    if auth_context:
        auth_lines = "".join([
            f"<li><b>Quality</b>: {esc(auth_context.get('auth_quality'))}</li>",
            f"<li><b>Passed</b>: {esc(auth_context.get('auth_preflight_passed'))}</li>",
            f"<li><b>Reasons</b>: {esc(auth_reasons or '-')}</li>",
            f"<li><b>Authenticated surfaces</b>: {esc(auth_context.get('authenticated_surface_count'))}</li>",
            f"<li><b>User-specific markers</b>: {esc(auth_context.get('user_specific_marker_count'))}</li>",
            f"<li><b>Recommendation</b>: {esc(auth_context.get('auth_preflight_recommendation') or '-')}</li>",
        ])
    discovery_reasons = discovery_context.get("discovery_degraded_reasons") or []
    if isinstance(discovery_reasons, (list, tuple)):
        discovery_reasons = ", ".join(str(reason) for reason in discovery_reasons)
    discovery_sources = discovery_context.get("recovery_sources_attempted") or []
    if isinstance(discovery_sources, (list, tuple)):
        discovery_sources = ", ".join(str(source) for source in discovery_sources)
    discovery_lines = ""
    if discovery_context:
        discovery_lines = "".join([
            f"<li><b>Quality</b>: {esc(discovery_context.get('discovery_quality'))}</li>",
            f"<li><b>URLs selected</b>: {esc(discovery_context.get('selected_url_count'))}</li>",
            f"<li><b>URL cap</b>: {esc(discovery_context.get('requested_url_cap'))}</li>",
            f"<li><b>Discovered URLs</b>: {esc(discovery_context.get('discovered_url_count'))}</li>",
            f"<li><b>Seed only</b>: {esc(discovery_context.get('seed_only'))}</li>",
            f"<li><b>Recovery sources</b>: {esc(discovery_sources or '-')}</li>",
            f"<li><b>Recovery URLs added</b>: {esc(discovery_context.get('recovery_urls_added'))}</li>",
            f"<li><b>Warning</b>: {esc(discovery_context.get('coverage_warning') or '-')}</li>",
            f"<li><b>Reasons</b>: {esc(discovery_reasons or '-')}</li>",
        ])
    quality_blockers = quality_context.get("client_ready_blockers") or []
    if isinstance(quality_blockers, (list, tuple)):
        quality_blockers = ", ".join(str(blocker) for blocker in quality_blockers)
    quality_warnings = quality_context.get("quality_warnings") or []
    if isinstance(quality_warnings, (list, tuple)):
        quality_warnings = ", ".join(str(warning) for warning in quality_warnings)
    quality_lines = "".join([
        f"<li><b>Report confidence</b>: {esc(quality_context.get('report_confidence'))}</li>",
        f"<li><b>Input quality</b>: {esc(quality_context.get('input_quality'))}</li>",
        f"<li><b>Business logic quality</b>: {esc(quality_context.get('business_logic_quality'))}</li>",
        f"<li><b>Client ready</b>: {esc(quality_context.get('client_ready'))}</li>",
        f"<li><b>Client-ready reason</b>: {esc(quality_context.get('client_ready_reason'))}</li>",
        f"<li><b>Client-ready blockers</b>: {esc(quality_blockers or '-')}</li>",
        f"<li><b>Warnings</b>: {esc(quality_warnings or '-')}</li>",
    ])
    execution_lines = ""
    if execution_context:
        execution_items = []
        if any(execution_context.get(key) for key in ("license_mode", "license_tier", "license_state", "module_access")):
            execution_items.extend([
                f"<li><b>License mode</b>: {esc(execution_context.get('license_mode'))}</li>",
                f"<li><b>License tier</b>: {esc(execution_context.get('license_tier') or '-')}</li>",
                f"<li><b>License state</b>: {esc(execution_context.get('license_state'))}</li>",
                f"<li><b>Module access</b>: {esc(execution_context.get('module_access'))}</li>",
            ])
        if "bounty_mode" in execution_context:
            execution_items.extend([
                f"<li><b>Bounty Mode</b>: {esc(execution_context.get('bounty_mode'))}</li>",
                f"<li><b>Targeting</b>: {esc(execution_context.get('targeting'))}</li>",
                f"<li><b>Researcher header</b>: {esc('configured' if execution_context.get('researcher_header_configured') else 'not configured')}</li>",
                f"<li><b>Request rate ceiling</b>: {esc(execution_context.get('request_rate_limit_rps'))} rps</li>",
            ])
        duration_seconds = execution_context.get("scan_duration_seconds", execution_context.get("duration_seconds"))
        if duration_seconds is not None:
            execution_items.append(
                f"<li><b>Scan duration</b>: {esc(duration_seconds)}s</li>"
            )
        execution_lines = "".join(execution_items)

    finding_sections = []

    for severity, severity_findings in grouped_findings:
        cards = []

        for finding in severity_findings:
            payload_block = ""
            evidence_block = ""
            description_block = ""
            summary_block = ""
            impact_block = ""
            reproduction_block = ""
            recommendation_block = ""
            request_block = ""
            response_block = ""
            confidence_block = ""
            auth_context_block = ""
            similarity_block = ""
            identifiers_block = ""
            ownership_block = ""
            evidence_summary_block = ""
            affected_url = finding.get("affected_url") or finding.get("url") or ""
            affected_url_block = (
                "<div class='finding-block'>"
                "<div class='label'>Affected URL</div>"
                f"<div class='value break url-value'>{esc(affected_url) or '-'}</div>"
                "</div>"
            )

            payload_text = _format_display_value(finding.get("payload"))
            if payload_text:
                payload_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Payload</div>"
                    f"<pre>{esc(payload_text)}</pre>"
                    "</div>"
                )

            evidence_text = finding.get("evidence_text") or _format_display_value(finding.get("evidence"))
            if evidence_text or finding.get("evidence") is not None:
                evidence_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Evidence</div>"
                    f"<pre>{esc(evidence_text) or '-'}</pre>"
                    "</div>"
                )

            description_text = _format_display_value(finding.get("description"))
            if description_text:
                description_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Description</div>"
                    f"<div class='value'>{esc(description_text)}</div>"
                    "</div>"
                )

            summary_text = _format_display_value(finding.get("summary"))
            if summary_text:
                summary_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Summary</div>"
                    f"<div class='value'>{esc(summary_text)}</div>"
                    "</div>"
                )

            business_impact_text = _format_display_value(finding.get("business_impact"))
            business_impact_block = ""
            if business_impact_text:
                business_impact_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Business Impact</div>"
                    f"<div class='value'>{esc(business_impact_text)}</div>"
                    "</div>"
                )

            impact_text = _format_display_value(finding.get("impact"))
            if impact_text:
                impact_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Impact</div>"
                    f"<div class='value'>{esc(impact_text)}</div>"
                    "</div>"
                )

            reproduction_text = _format_display_value(finding.get("reproduction_steps"))
            if reproduction_text:
                reproduction_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Reproduction</div>"
                    f"<pre>{esc(reproduction_text)}</pre>"
                    "</div>"
                )

            recommendation_text = _format_display_value(finding.get("recommendation"))
            if recommendation_text:
                recommendation_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Recommendation</div>"
                    f"<div class='value'>{esc(recommendation_text)}</div>"
                    "</div>"
                )

            request_text = _format_display_value(finding.get("request_example"))
            if request_text:
                request_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Request Example</div>"
                    f"<pre>{esc(request_text)}</pre>"
                    "</div>"
                )

            response_text = _format_display_value(finding.get("response_example"))
            if response_text:
                response_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Response Example</div>"
                    f"<pre>{esc(response_text)}</pre>"
                    "</div>"
                )

            title_text = finding.get("title") or finding.get("vuln_type")
            owasp_text = _format_display_value(finding.get("owasp"))
            cwe_text = _format_display_value(finding.get("cwe"))
            confidence_reason_text = _format_display_value(finding.get("confidence_reason"))
            if confidence_reason_text:
                confidence_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Confidence Explanation</div>"
                    f"<div class='value'>{esc(confidence_reason_text)}</div>"
                    "</div>"
                )

            auth_context_text = _format_display_value(finding.get("auth_context_validation"))
            if auth_context_text:
                auth_context_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Auth Context Validation</div>"
                    f"<div class='value'>{esc(auth_context_text)}</div>"
                    "</div>"
                )

            similarity_text = _format_display_value(finding.get("similarity"))
            length_delta_text = _format_display_value(finding.get("length_delta"))
            if similarity_text or length_delta_text:
                similarity_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Similarity / Length Delta</div>"
                    f"<div class='value'>{esc(similarity_text) or '-'} / {esc(length_delta_text) or '-'}</div>"
                    "</div>"
                )

            identifier_fields = finding.get("identifier_fields") or []
            if identifier_fields:
                identifiers_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Identifier Fields</div>"
                    f"<div class='value'>{esc(', '.join([str(x) for x in identifier_fields]))}</div>"
                    "</div>"
                )

            ownership_indicators = finding.get("ownership_indicators") or []
            if ownership_indicators:
                ownership_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Ownership Indicators</div>"
                    f"<div class='value'>{esc(', '.join([str(x) for x in ownership_indicators]))}</div>"
                    "</div>"
                )

            evidence_summary_text = _format_display_value(finding.get("evidence_summary"))
            if evidence_summary_text:
                evidence_summary_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Evidence Summary</div>"
                    f"<pre>{esc(evidence_summary_text)}</pre>"
                    "</div>"
                )

            cards.append(
                "<article class='finding-card'>"
                "<div class='finding-header'>"
                f"<div><span class='finding-index'>#{esc(finding.get('index'))}</span> "
                f"<span class='severity-badge severity-{esc(severity)}'>{esc(finding.get('severity'))}</span></div>"
                f"<h4>{esc(title_text)}</h4>"
                "</div>"
                f"{affected_url_block}"
                "<div class='finding-grid'>"
                f"<div><div class='label'>Parameter / location</div><div class='value'>{esc(finding.get('location')) or '-'}</div></div>"
                f"<div><div class='label'>Risk score</div><div class='value'>{esc(finding.get('risk_score')) or '-'}</div></div>"
                f"<div><div class='label'>Confidence</div><div class='value'>{esc(finding.get('confidence')) or '-'}</div></div>"
                f"<div><div class='label'>OWASP</div><div class='value'>{esc(owasp_text) or '-'}</div></div>"
                f"<div><div class='label'>CWE</div><div class='value'>{esc(cwe_text) or '-'}</div></div>"
                "</div>"
                f"{confidence_block}"
                f"{summary_block}"
                f"{description_block}"
                f"{business_impact_block}"
                f"{impact_block}"
                f"{payload_block}"
                f"{evidence_block}"
                f"{evidence_summary_block}"
                f"{request_block}"
                f"{response_block}"
                f"{reproduction_block}"
                f"{recommendation_block}"
                f"{auth_context_block}"
                f"{similarity_block}"
                f"{identifiers_block}"
                f"{ownership_block}"
                "</article>"
            )

        finding_sections.append(
            "<section class='severity-group'>"
            f"<h3>{esc(severity.title())} ({esc(len(severity_findings))})</h3>"
            f"{''.join(cards)}"
            "</section>"
        )

    html_doc = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8"/>
<title>SentinelHunter Report {esc(scan_id)}</title>

<style>

body {{
font-family: Arial, sans-serif;
margin: 20px;
color: #222;
line-height: 1.5;
background: #fff;
}}

.meta {{
margin-bottom: 16px;
display: grid;
grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
gap: 8px 16px;
}}

.box {{
border: 1px solid #ddd;
padding: 16px;
border-radius: 8px;
margin-bottom: 16px;
background: #fafafa;
}}

h1, h2, h3, h4 {{
margin-top: 0;
}}

.summary-grid {{
display: grid;
grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
gap: 16px;
}}

.summary-list {{
margin: 0;
padding-left: 18px;
}}

pre {{
white-space: pre-wrap;
word-break: break-all;
margin: 0;
font-family: Consolas, "Courier New", monospace;
font-size: 12px;
background: #f4f4f4;
border: 1px solid #e1e1e1;
border-radius: 6px;
padding: 10px;
}}

.muted {{
color: #666;
font-size: 12px;
}}

.severity-group {{
margin-bottom: 20px;
}}

.finding-card {{
border: 1px solid #ddd;
border-radius: 8px;
padding: 14px;
margin-bottom: 12px;
background: #fff;
}}

.finding-header {{
display: flex;
justify-content: space-between;
align-items: flex-start;
gap: 12px;
margin-bottom: 10px;
}}

.finding-index {{
font-weight: bold;
margin-right: 8px;
}}

.severity-badge {{
display: inline-block;
padding: 2px 8px;
border-radius: 999px;
font-size: 12px;
font-weight: bold;
background: #ececec;
}}

.severity-critical, .severity-high {{
background: #f8d7da;
}}

.severity-medium {{
background: #fff3cd;
}}

.severity-low, .severity-info, .severity-informational {{
background: #d1ecf1;
}}

.finding-grid {{
display: grid;
grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
gap: 12px 16px;
margin-bottom: 12px;
}}

.label {{
font-size: 12px;
font-weight: bold;
color: #555;
margin-bottom: 4px;
text-transform: uppercase;
letter-spacing: 0.04em;
}}

.value {{
font-size: 14px;
}}

.break {{
word-break: break-all;
}}

.finding-block {{
margin-top: 10px;
}}

.url-value {{
font-family: Consolas, "Courier New", monospace;
}}

</style>

</head>

<body>

<h1>SentinelHunter Report</h1>

<div class="meta muted">
<div><b>Scan ID:</b> {esc(scan_id)}</div>
<div><b>Target:</b> {esc(target)}</div>
<div><b>Mode:</b> {esc(mode)}</div>
<div><b>Generated UTC:</b> {esc(generated_at_utc)}</div>
<div><b>Generated Local:</b> {esc(generated_at_local)} {esc(generated_timezone)}</div>
</div>

<div class="box">

<h2>Summary</h2>

<p><b>Total findings:</b> {esc(summary.get("total"))}</p>

<div class="summary-grid">

<div>
<h3>By severity</h3>
<ul class="summary-list">{sev_lines}</ul>
</div>

<div>
<h3>By type</h3>
<ul class="summary-list">{type_lines}</ul>
</div>

<div>
<h3>Delivery readiness</h3>
<ul class="summary-list">{delivery_lines}</ul>
</div>

{f'<div><h3>Discovery / Coverage</h3><ul class="summary-list">{discovery_lines}</ul></div>' if discovery_lines else ''}

<div><h3>Report Quality</h3><ul class="summary-list">{quality_lines}</ul></div>

{f'<div><h3>Auth Context Quality</h3><ul class="summary-list">{auth_lines}</ul></div>' if auth_lines else ''}

{f'<div><h3>Execution context</h3><ul class="summary-list">{execution_lines}</ul></div>' if execution_lines else ''}

</div>
</div>

<div class="box">

<h2>Findings By Severity</h2>

{''.join(finding_sections) if finding_sections else '<p class="muted">No findings.</p>'}

</div>

<p class="muted">
Authorized testing only. The author is not responsible for misuse.
</p>

</body>
</html>
"""

    path = os.path.join(out_dir, f"report_{scan_id}.html")

    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)

    return path
