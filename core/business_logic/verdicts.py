VERDICT_EXPECTED_BEHAVIOR = "expected_behavior"
VERDICT_INTERESTING_VARIATION = "interesting_variation"
VERDICT_LIKELY_BUSINESS_LOGIC_BUG = "likely_business_logic_bug"
VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG = "confirmed_business_logic_bug"
VERDICT_INSUFFICIENT_EVIDENCE = "insufficient_evidence"
VERDICT_UNSAFE_OR_UNAUTHORIZED = "unsafe_or_unauthorized"

REPORTABILITY_CLIENT_REPORTABLE = "client_reportable"
REPORTABILITY_INTERNAL_REVIEW = "internal_review"
REPORTABILITY_SUPPRESSED = "suppressed"

ALLOWED_VERDICTS = {
    VERDICT_EXPECTED_BEHAVIOR,
    VERDICT_INTERESTING_VARIATION,
    VERDICT_LIKELY_BUSINESS_LOGIC_BUG,
    VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG,
    VERDICT_INSUFFICIENT_EVIDENCE,
    VERDICT_UNSAFE_OR_UNAUTHORIZED,
}
ALLOWED_REPORTABILITY = {
    REPORTABILITY_CLIENT_REPORTABLE,
    REPORTABILITY_INTERNAL_REVIEW,
    REPORTABILITY_SUPPRESSED,
}


def _has_client_ready_proof(evidence_strength):
    if evidence_strength in ("strong", "confirmed", "client_ready"):
        return True

    if not isinstance(evidence_strength, dict):
        return False

    return all([
        bool(evidence_strength.get("intended_rule") or evidence_strength.get("expected_behavior")),
        bool(evidence_strength.get("observed_violation") or evidence_strength.get("observed_behavior")),
        bool(evidence_strength.get("before_after_evidence") or evidence_strength.get("before_after")),
        bool(evidence_strength.get("controlled_test") or evidence_strength.get("controlled_safe_source")),
        bool(evidence_strength.get("authorization_confirmed")),
    ])


def business_logic_reportability_for_verdict(verdict, evidence_strength=None):
    if verdict == VERDICT_CONFIRMED_BUSINESS_LOGIC_BUG:
        if _has_client_ready_proof(evidence_strength):
            return REPORTABILITY_CLIENT_REPORTABLE
        return REPORTABILITY_INTERNAL_REVIEW

    if verdict in (VERDICT_LIKELY_BUSINESS_LOGIC_BUG, VERDICT_INTERESTING_VARIATION):
        return REPORTABILITY_INTERNAL_REVIEW

    if verdict == VERDICT_INSUFFICIENT_EVIDENCE:
        if evidence_strength in (None, "", "none"):
            return REPORTABILITY_SUPPRESSED
        return REPORTABILITY_INTERNAL_REVIEW

    if verdict in (VERDICT_UNSAFE_OR_UNAUTHORIZED, VERDICT_EXPECTED_BEHAVIOR):
        return REPORTABILITY_SUPPRESSED

    return REPORTABILITY_INTERNAL_REVIEW
