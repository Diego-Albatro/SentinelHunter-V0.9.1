from core.business_logic.verdicts import (
    REPORTABILITY_CLIENT_REPORTABLE,
    REPORTABILITY_INTERNAL_REVIEW,
    VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
    VERDICT_INSUFFICIENT_EVIDENCE,
    VERDICT_INTERESTING_VARIATION,
    VERDICT_LIKELY_BUSINESS_LOGIC_BUG,
)


BUSINESS_LOGIC_VULN_TYPE = "business_logic_bug"
BUSINESS_LOGIC_PARAMETER = "BUSINESS_LOGIC"


def _manifest_value(manifest, key, default=""):
    return dict(manifest or {}).get(key, default)


def _validation_value(validation_result, key, default=""):
    return dict(validation_result or {}).get(key, default)


def _confidence(validation_result, default=0.85):
    try:
        return float(_validation_value(validation_result, "confidence", default))
    except Exception:
        return default


def _evidence_summary(manifest, validation_result):
    validation_result = dict(validation_result or {})
    source_summary = dict(validation_result.get("evidence_summary") or {})
    summary = {
        "workflow": _manifest_value(manifest, "workflow") or validation_result.get("workflow"),
        "rule": _manifest_value(manifest, "rule") or validation_result.get("rule"),
        "expected_behavior": (
            _manifest_value(manifest, "expected_behavior")
            or validation_result.get("expected_behavior")
        ),
        "observed_behavior": validation_result.get("observed_behavior"),
        "missing_evidence": list(validation_result.get("missing_evidence") or []),
        "controlled_test": source_summary.get("controlled_test"),
        "authorization_confirmed": source_summary.get("authorization_confirmed"),
    }
    summary.update(source_summary)
    return summary


def _safe_reproduction_steps():
    return [
        "Use an authorized test account in staging or an explicitly approved test scope.",
        "Apply the safe test workflow once with the controlled input.",
        "Repeat the same workflow using the same controlled input.",
        "Compare before and after state fields from the supplied evidence.",
        "Confirm the application violated the intended business rule.",
    ]


def _recommendation():
    return (
        "Enforce the business rule server-side, add idempotency or one-time-use checks, "
        "validate state transitions on the server, and log and alert repeated abuse attempts."
    )


def _impact(manifest):
    workflow = str(_manifest_value(manifest, "workflow") or "").strip()
    if workflow == "coupon_reuse_check":
        return (
            "A user may obtain repeated discount benefit beyond the intended one-use rule, "
            "which can reduce revenue and undermine abuse controls."
        )
    return (
        "The application accepted a workflow outcome that violated the intended business rule."
    )


def _human_evidence(manifest, validation_result):
    rule = _manifest_value(manifest, "rule") or _validation_value(validation_result, "rule")
    expected = _manifest_value(manifest, "expected_behavior") or _validation_value(
        validation_result,
        "expected_behavior",
    )
    observed = _validation_value(validation_result, "observed_behavior")
    reason = _validation_value(validation_result, "reason")
    return (
        f"Rule '{rule}' expected '{expected}', but observed '{observed}'. "
        f"Validator reason: {reason}."
    )


def _base_record(manifest, validation_result, validation_status, reportability):
    manifest = dict(manifest or {})
    validation_result = dict(validation_result or {})
    rule = manifest.get("rule") or validation_result.get("rule") or "business logic rule"
    target = manifest.get("target") or ""

    return {
        "vuln_type": BUSINESS_LOGIC_VULN_TYPE,
        "business_logic_workflow": manifest.get("workflow") or validation_result.get("workflow"),
        "business_logic_rule": rule,
        "title": f"Business Logic Rule Violation: {rule}",
        "severity": "High",
        "confidence": _confidence(validation_result),
        "risk_score": 7.0,
        "url": target,
        "affected_url": target,
        "parameter": BUSINESS_LOGIC_PARAMETER,
        "evidence": _human_evidence(manifest, validation_result),
        "evidence_summary": _evidence_summary(manifest, validation_result),
        "validation_status": validation_status,
        "reportability": reportability,
        "recommendation": _recommendation(),
        "impact": _impact(manifest),
        "reproduction_steps": _safe_reproduction_steps(),
        "safety_notes": list(validation_result.get("safety_notes") or ["dry_run_only"]),
    }


def build_business_logic_finding(manifest, validation_result):
    validation_result = dict(validation_result or {})
    if not (
        validation_result.get("verdict") == VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG
        and validation_result.get("reportability") == REPORTABILITY_CLIENT_REPORTABLE
        and validation_result.get("client_ready") is True
    ):
        return None

    finding = _base_record(
        manifest,
        validation_result,
        validation_status="validated",
        reportability=REPORTABILITY_CLIENT_REPORTABLE,
    )
    finding["severity"] = "High"
    finding["risk_score"] = 7.0
    return finding


def build_business_logic_review_record(manifest, validation_result):
    validation_result = dict(validation_result or {})
    if validation_result.get("verdict") not in {
        VERDICT_INTERESTING_VARIATION,
        VERDICT_LIKELY_BUSINESS_LOGIC_BUG,
        VERDICT_INSUFFICIENT_EVIDENCE,
    }:
        return None

    record = _base_record(
        manifest,
        validation_result,
        validation_status="needs_manual_review",
        reportability=REPORTABILITY_INTERNAL_REVIEW,
    )
    record["severity"] = "Medium"
    record["risk_score"] = 4.0
    return record
