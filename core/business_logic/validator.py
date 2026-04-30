from core.business_logic.manifest import validate_business_logic_manifest
from core.business_logic.verdicts import (
    REPORTABILITY_CLIENT_REPORTABLE,
    REPORTABILITY_INTERNAL_REVIEW,
    REPORTABILITY_SUPPRESSED,
    VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
    VERDICT_EXPECTED_BEHAVIOR,
    VERDICT_INSUFFICIENT_EVIDENCE,
    VERDICT_INTERESTING_VARIATION,
    VERDICT_UNSAFE_OR_UNAUTHORIZED,
    business_logic_reportability_for_verdict,
)


def _base_result(manifest, evidence):
    manifest = dict(manifest or {})
    evidence = dict(evidence or {})
    return {
        "workflow": manifest.get("workflow"),
        "rule": manifest.get("rule"),
        "verdict": VERDICT_INSUFFICIENT_EVIDENCE,
        "reportability": REPORTABILITY_INTERNAL_REVIEW,
        "confidence": 0.0,
        "reason": "",
        "missing_evidence": [],
        "observed_behavior": "",
        "expected_behavior": manifest.get("expected_behavior"),
        "evidence_summary": {},
        "safety_notes": [
            "dry_run_only",
            "no_network_calls",
            "no_live_replay",
            "no_coupon_bruteforce",
            "no_payment_refund_or_purchase_actions",
        ],
        "client_ready": False,
    }


def _missing_required_evidence(manifest, evidence):
    required = list((manifest or {}).get("evidence_required") or [])
    return [
        field_name
        for field_name in required
        if field_name not in evidence or evidence.get(field_name) in (None, "")
    ]


def _to_number(value):
    try:
        return float(value)
    except Exception:
        return None


def _repeated_discount_proven(evidence):
    before = _to_number(evidence.get("cart_total_before"))
    after_first = _to_number(evidence.get("cart_total_after_first"))
    after_second = _to_number(evidence.get("cart_total_after_second"))
    if before is None or after_first is None or after_second is None:
        return False
    return after_first < before and after_second < after_first


def _evidence_summary(evidence):
    summary_keys = (
        "first_use_success",
        "second_use_success",
        "cart_total_before",
        "cart_total_after_first",
        "cart_total_after_second",
        "controlled_test",
        "authorization_confirmed",
    )
    return {key: evidence.get(key) for key in summary_keys if key in evidence}


def _finalize(result, verdict, reason, confidence, observed_behavior, evidence_strength=None):
    reportability = business_logic_reportability_for_verdict(verdict, evidence_strength)
    result.update({
        "verdict": verdict,
        "reportability": reportability,
        "confidence": confidence,
        "reason": reason,
        "observed_behavior": observed_behavior,
        "client_ready": reportability == REPORTABILITY_CLIENT_REPORTABLE,
    })
    return result


def _validate_coupon_reuse(manifest, evidence):
    result = _base_result(manifest, evidence)
    result["evidence_summary"] = _evidence_summary(evidence)

    missing = _missing_required_evidence(manifest, evidence)
    if missing:
        result["missing_evidence"] = missing
        return _finalize(
            result,
            VERDICT_INSUFFICIENT_EVIDENCE,
            "required_evidence_missing",
            0.1,
            "coupon_reuse_not_assessable",
            evidence_strength="partial",
        )

    first_success = evidence.get("first_use_success") is True
    second_success = evidence.get("second_use_success") is True
    expected_behavior = str(manifest.get("expected_behavior") or "").strip().lower()

    if first_success and not second_success and expected_behavior == "second_use_rejected":
        return _finalize(
            result,
            VERDICT_EXPECTED_BEHAVIOR,
            "coupon_second_use_rejected_as_expected",
            0.9,
            "second_coupon_use_rejected",
        )

    if first_success and second_success and expected_behavior == "second_use_rejected":
        if evidence.get("controlled_test") is True and _repeated_discount_proven(evidence):
            proof = {
                "intended_rule": manifest.get("rule"),
                "expected_behavior": manifest.get("expected_behavior"),
                "observed_violation": "second_coupon_use_applied",
                "before_after_evidence": True,
                "controlled_test": True,
                "authorization_confirmed": evidence.get("authorization_confirmed") is True,
            }
            return _finalize(
                result,
                VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
                "coupon_reuse_rule_violation",
                0.95,
                "second_coupon_use_applied_repeated_benefit",
                evidence_strength=proof,
            )

        return _finalize(
            result,
            VERDICT_INTERESTING_VARIATION,
            "coupon_second_use_success_without_repeated_benefit_proof",
            0.45,
            "second_coupon_use_success_not_fully_proven",
            evidence_strength="partial",
        )

    return _finalize(
        result,
        VERDICT_INSUFFICIENT_EVIDENCE,
        "coupon_reuse_evidence_does_not_match_supported_pattern",
        0.2,
        "coupon_reuse_not_assessable",
        evidence_strength="partial",
    )


def validate_business_logic_evidence(manifest, evidence):
    manifest_validation = validate_business_logic_manifest(manifest)
    normalized_manifest = manifest_validation.get("manifest") or dict(manifest or {})
    evidence = dict(evidence or {})
    result = _base_result(normalized_manifest, evidence)

    if evidence.get("authorization_confirmed") is False:
        return _finalize(
            result,
            VERDICT_UNSAFE_OR_UNAUTHORIZED,
            "authorization_not_confirmed",
            0.0,
            "evidence_not_authorized",
        )

    if not manifest_validation.get("ok"):
        result["missing_evidence"] = [
            error.get("field")
            for error in manifest_validation.get("errors", [])
            if error.get("field")
        ]
        return _finalize(
            result,
            VERDICT_INSUFFICIENT_EVIDENCE,
            "manifest_validation_failed",
            0.0,
            "manifest_invalid",
            evidence_strength="partial",
        )

    if normalized_manifest.get("workflow") == "coupon_reuse_check":
        return _validate_coupon_reuse(normalized_manifest, evidence)

    missing = _missing_required_evidence(normalized_manifest, evidence)
    if missing:
        result["missing_evidence"] = missing
        return _finalize(
            result,
            VERDICT_INSUFFICIENT_EVIDENCE,
            "required_evidence_missing",
            0.1,
            "business_logic_not_assessable",
            evidence_strength="partial",
        )

    return _finalize(
        result,
        VERDICT_INTERESTING_VARIATION,
        "workflow_not_yet_specialized_for_confirmation",
        0.35,
        "provided_evidence_requires_manual_review",
        evidence_strength="partial",
    )
