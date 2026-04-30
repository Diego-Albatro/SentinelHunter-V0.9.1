from difflib import SequenceMatcher


BLOCKED_AUTH_REQUIRED = "blocked_auth_required"
BLOCKED_FORBIDDEN = "blocked_forbidden"
MISSING_OR_MASKED = "missing_or_masked"
ACCESSIBLE = "accessible"
SERVER_ERROR = "server_error"
UNKNOWN = "unknown"

CONFIRMED_ACCESS_BYPASS = "confirmed_access_bypass"
LIKELY_ACCESS_BYPASS = "likely_access_bypass"
INTERESTING_VARIATION = "interesting_variation"
NORMAL_AUTH_BEHAVIOR = "normal_auth_behavior"
SOFT_404_OR_DEFAULT_ERROR = "soft_404_or_default_error"
INSUFFICIENT_EVIDENCE = "insufficient_evidence"
SUPPRESSED_NOISE = "suppressed_noise"

STATUS_DELTA_WITHOUT_OWNERSHIP_PROOF = "status_delta_without_ownership_proof"

_DEFAULT_ERROR_MARKERS = (
    "access denied",
    "forbidden",
    "not found",
    "unauthorized",
    "permission denied",
    "resource not found",
    "page not found",
    "404",
    "403",
    "401",
)
_LOGIN_OR_DENIAL_MARKERS = (
    "access denied",
    "forbidden",
    "login",
    "log in",
    "sign in",
    "signin",
    "authentication required",
    "please authenticate",
    "permission denied",
    "unauthorized",
)
_SENSITIVE_MARKERS = (
    "account_id",
    "api_key",
    "billing",
    "card",
    "csrf",
    "email",
    "invoice",
    "order_id",
    "profile",
    "session",
    "ssn",
    "token",
    "user_id",
)
_PROOF_TEXT_FIELDS = (
    "body",
    "body_preview",
    "candidate_body",
    "candidate_response_body",
    "content_sample",
    "evidence_text",
    "protected_content",
    "response_body",
    "response_text",
    "sensitive_content",
    "user_a_body",
    "user_b_body",
)


def _as_int(value):
    try:
        return int(value)
    except Exception:
        return None


def _as_float(value, default=0.0):
    try:
        return float(value)
    except Exception:
        return default


def _as_dict(value):
    if isinstance(value, dict):
        return value
    if value is None or isinstance(value, (str, bytes, int, float, bool)):
        return {}

    response = {}
    for field in ("status", "status_code", "body", "text", "content", "headers", "url"):
        if hasattr(value, field):
            try:
                response[field] = getattr(value, field)
            except Exception:
                pass
    return response


def _first_present(*values):
    for value in values:
        if value is not None:
            return value
    return None


def _response_status(response):
    response = _as_dict(response)
    return _as_int(
        _first_present(
            response.get("status"),
            response.get("status_code"),
            response.get("candidate_status"),
            response.get("baseline_status"),
        )
    )


def _response_body(response):
    response = _as_dict(response)
    value = _first_present(
        response.get("body"),
        response.get("text"),
        response.get("content"),
        response.get("response_body"),
        response.get("body_preview"),
        "",
    )
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", errors="replace")
        except Exception:
            return ""
    return str(value or "")


def _response_length(response):
    response = _as_dict(response)
    explicit_length = _first_present(
        response.get("length"),
        response.get("content_length"),
        response.get("body_length"),
        response.get("response_length"),
    )
    parsed = _as_int(explicit_length)
    if parsed is not None:
        return parsed
    return len(_response_body(response))


def _collection_present(value):
    if value is None:
        return False
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return bool(str(value).strip())


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, dict):
        return [str(key) for key, present in value.items() if present]
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item or "").strip()]
    text = str(value or "").strip()
    return [text] if text else []


def _markers_present_in_body(response, markers):
    body = _response_body(response).lower()
    return [marker for marker in _as_list(markers) if marker.lower() in body]


def _combined_evidence_text(evidence):
    evidence = _as_dict(evidence)
    parts = []
    for key in _PROOF_TEXT_FIELDS:
        value = evidence.get(key)
        if isinstance(value, (list, tuple, set)):
            parts.extend(str(item) for item in value)
        elif isinstance(value, dict):
            parts.extend(str(item) for item in value.values())
        elif value is not None:
            parts.append(str(value))
    return " ".join(parts).lower()


def classify_response_status(status):
    status = _as_int(status)
    if status == 401:
        return BLOCKED_AUTH_REQUIRED
    if status == 403:
        return BLOCKED_FORBIDDEN
    if status == 404:
        return MISSING_OR_MASKED
    if status is not None and 200 <= status < 400:
        return ACCESSIBLE
    if status is not None and 500 <= status < 600:
        return SERVER_ERROR
    return UNKNOWN


def _same_status_family(left_status, right_status):
    left_status = _as_int(left_status)
    right_status = _as_int(right_status)
    if left_status is None or right_status is None:
        return False
    return left_status // 100 == right_status // 100


def _similar_length(left_length, right_length, tolerance=0.12):
    if left_length <= 0 and right_length <= 0:
        return True
    largest = max(left_length, right_length, 1)
    return abs(left_length - right_length) / largest <= tolerance


def _text_similarity(left, right):
    left = str(left or "")
    right = str(right or "")
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left[:8000], right[:8000]).ratio()


def _has_default_error_marker(body):
    lowered = str(body or "").lower()
    return any(marker in lowered for marker in _DEFAULT_ERROR_MARKERS)


def _has_login_or_denial_marker(body):
    lowered = str(body or "").lower()
    return any(marker in lowered for marker in _LOGIN_OR_DENIAL_MARKERS)


def _evidence_indicators(evidence, fields, body_markers=()):
    evidence = _as_dict(evidence)
    indicators = []
    for field in fields:
        indicators.extend(_as_list(evidence.get(field)))

    combined = _combined_evidence_text(evidence)
    for marker in body_markers:
        if marker in combined:
            indicators.append(marker)

    return list(dict.fromkeys(indicators))


def is_soft_404_or_default_error(candidate_response, known_default_responses=None):
    candidate_response = _as_dict(candidate_response)
    candidate_status = _response_status(candidate_response)
    candidate_body = _response_body(candidate_response)
    candidate_length = _response_length(candidate_response)

    if classify_response_status(candidate_status) not in {
        BLOCKED_AUTH_REQUIRED,
        BLOCKED_FORBIDDEN,
        MISSING_OR_MASKED,
    }:
        return False

    defaults = list(known_default_responses or [])
    if not defaults:
        return _has_default_error_marker(candidate_body)

    for default_response in defaults:
        default_status = _response_status(default_response)
        default_body = _response_body(default_response)
        default_length = _response_length(default_response)
        if not _same_status_family(candidate_status, default_status):
            continue
        if not _similar_length(candidate_length, default_length):
            continue
        if _text_similarity(candidate_body, default_body) >= 0.90:
            return True
        if _has_default_error_marker(candidate_body) and _has_default_error_marker(default_body):
            return True

    return False


def is_default_denial_response(candidate_response, known_default_responses=None):
    candidate_response = _as_dict(candidate_response)
    candidate_body = _response_body(candidate_response)
    candidate_length = _response_length(candidate_response)

    if is_soft_404_or_default_error(
        candidate_response,
        known_default_responses=known_default_responses,
    ):
        return True

    if _has_login_or_denial_marker(candidate_body):
        return True

    return candidate_length == 0


def has_strong_access_proof(evidence):
    evidence = _as_dict(evidence)
    strong_fields = (
        "ownership_indicators",
        "sensitive_content_indicators",
        "sensitive_indicators",
        "protected_content_indicators",
        "protected_content_observed",
        "wrong_user_access_confirmed",
        "wrong_user_object_access",
        "cross_user_replay_confirmed",
        "authenticated_cross_user_replay",
        "protected_endpoint_accessible",
        "protected_content_changed_to_accessible",
    )
    if any(_collection_present(evidence.get(field)) for field in strong_fields):
        return True

    combined = _combined_evidence_text(evidence)
    return any(marker in combined for marker in _SENSITIVE_MARKERS)


def _protected_content_indicators(evidence):
    return _evidence_indicators(
        evidence,
        (
            "protected_content_indicators",
            "sensitive_content_indicators",
            "sensitive_indicators",
            "sensitive_endpoint_markers",
        ),
        body_markers=_SENSITIVE_MARKERS,
    )


def _ownership_indicators(evidence):
    return _evidence_indicators(
        evidence,
        (
            "ownership_indicators",
            "identifier_fields",
            "user_specific_indicators",
            "user_specific_markers",
        ),
    )


def _baseline_more_restricted_than_candidate(baseline_status, candidate_status):
    baseline_class = classify_response_status(baseline_status)
    candidate_class = classify_response_status(candidate_status)
    return (
        baseline_class in {BLOCKED_AUTH_REQUIRED, BLOCKED_FORBIDDEN, MISSING_OR_MASKED}
        and candidate_class == ACCESSIBLE
    )


def validate_access_bypass(
    url,
    baseline_response=None,
    candidate_response=None,
    evidence=None,
    known_default_responses=None,
    allow_status_only=False,
):
    evidence = _as_dict(evidence)
    baseline_status = _response_status(baseline_response)
    candidate_status = _response_status(candidate_response)
    baseline_class = classify_response_status(baseline_status)
    candidate_class = classify_response_status(candidate_status)
    protected_indicators = _protected_content_indicators(evidence)
    ownership_indicators = _ownership_indicators(evidence)
    strong_proof = has_strong_access_proof(evidence)
    accessible_with_proof = candidate_class == ACCESSIBLE and strong_proof
    default_denial = is_default_denial_response(
        candidate_response,
        known_default_responses=known_default_responses,
    )
    baseline_default_denial = is_default_denial_response(
        baseline_response,
        known_default_responses=known_default_responses,
    )
    baseline_body = _response_body(baseline_response)
    candidate_body = _response_body(candidate_response)
    body_similarity = _text_similarity(baseline_body, candidate_body)
    baseline_length = _response_length(baseline_response)
    candidate_length = _response_length(candidate_response)
    length_delta = abs(baseline_length - candidate_length)

    result = {
        "url": url,
        "baseline_status": baseline_status,
        "candidate_status": candidate_status,
        "baseline_classification": baseline_class,
        "candidate_classification": candidate_class,
        "classification": candidate_class,
        "verdict": INSUFFICIENT_EVIDENCE,
        "confidence": 0.2,
        "reason": "insufficient_access_bypass_evidence",
        "evidence_summary": {
            "strong_access_proof": strong_proof,
            "body_similarity": body_similarity,
            "length_delta": length_delta,
            "default_denial_detected": default_denial,
            "baseline_default_denial_detected": baseline_default_denial,
        },
        "reportability": "internal_review",
        "protected_content_indicators": protected_indicators,
        "ownership_indicators": ownership_indicators,
        "default_denial_detected": default_denial,
        "baseline_default_denial_detected": baseline_default_denial,
        "replay_safe": bool(evidence.get("replay_safe", True)),
    }

    if default_denial and not accessible_with_proof:
        result.update(
            verdict=SOFT_404_OR_DEFAULT_ERROR,
            confidence=0.2,
            reason="candidate_matches_default_denial_or_login_page",
            reportability="suppressed",
        )
        return result

    if candidate_class == ACCESSIBLE and candidate_length <= 8 and not strong_proof:
        result.update(
            verdict=INSUFFICIENT_EVIDENCE,
            confidence=0.25,
            reason="tiny_accessible_response_without_protected_content_proof",
            reportability="suppressed",
        )
        return result

    if _baseline_more_restricted_than_candidate(baseline_status, candidate_status):
        if strong_proof:
            result.update(
                verdict=CONFIRMED_ACCESS_BYPASS,
                confidence=0.9,
                reason="blocked_baseline_reached_accessible_protected_content",
                reportability="client_reportable",
            )
            return result

        if baseline_class == BLOCKED_AUTH_REQUIRED:
            result.update(
                verdict=NORMAL_AUTH_BEHAVIOR,
                confidence=0.65,
                reason="auth_required_baseline_accessible_candidate_without_bypass_proof",
                reportability="suppressed",
            )
            return result

        if allow_status_only:
            result.update(
                verdict=LIKELY_ACCESS_BYPASS,
                confidence=0.55,
                reason="status_only_access_bypass_candidate_requires_manual_proof",
                reportability="internal_review",
            )
            return result

        result.update(
            verdict=INTERESTING_VARIATION,
            confidence=0.55,
            reason="blocked_status_changed_to_accessible_without_protected_content_proof",
            reportability="internal_review",
        )
        return result

    if candidate_class in {BLOCKED_AUTH_REQUIRED, BLOCKED_FORBIDDEN, MISSING_OR_MASKED}:
        result.update(
            verdict=NORMAL_AUTH_BEHAVIOR,
            confidence=0.65,
            reason="blocked_or_masked_response_is_expected_auth_behavior",
            reportability="suppressed",
        )
        return result

    if candidate_class == ACCESSIBLE:
        result.update(
            verdict=INTERESTING_VARIATION,
            confidence=0.45,
            reason="accessible_response_requires_manual_proof_review",
            reportability="internal_review",
        )
        return result

    if candidate_class == SERVER_ERROR:
        result.update(
            verdict=SUPPRESSED_NOISE,
            confidence=0.35,
            reason="server_error_not_access_bypass_proof",
            reportability="suppressed",
        )

    return result


def validate_access_bypass_candidate(
    baseline_response,
    candidate_response,
    url,
    context=None,
    protected_markers=None,
    ownership_markers=None,
    allow_status_only=False,
):
    context = _as_dict(context)
    evidence = dict(_as_dict(context.get("evidence")))
    if protected_markers:
        evidence["protected_content_indicators"] = _markers_present_in_body(
            candidate_response,
            protected_markers,
        )
    if ownership_markers:
        evidence["ownership_indicators"] = _markers_present_in_body(
            candidate_response,
            ownership_markers,
        )
    if context.get("replay_safe") is not None:
        evidence["replay_safe"] = bool(context.get("replay_safe"))

    return validate_access_bypass(
        url,
        baseline_response=baseline_response,
        candidate_response=candidate_response,
        evidence=evidence,
        known_default_responses=context.get("known_default_responses"),
        allow_status_only=allow_status_only,
    )


def _field_from_finding(finding, field):
    if isinstance(finding, dict):
        return finding.get(field)
    return getattr(finding, field, None)


def _write_field_to_finding(finding, field, value):
    if isinstance(finding, dict):
        finding[field] = value
        return
    try:
        setattr(finding, field, value)
    except Exception:
        pass


def _finding_evidence(finding):
    evidence = _field_from_finding(finding, "evidence") or {}
    return evidence if isinstance(evidence, dict) else {}


def _length_delta(evidence):
    return _as_float(
        _first_present(
            evidence.get("length_delta"),
            evidence.get("length_difference"),
            evidence.get("len_diff"),
            evidence.get("length_diff"),
            evidence.get("delta"),
            0,
        )
    )


def status_delta_without_ownership_proof(finding):
    evidence = dict(_finding_evidence(finding))
    status_user_a = _as_int(
        _first_present(
            evidence.get("status_user_a"),
            evidence.get("user_a_status"),
            _field_from_finding(finding, "status_user_a"),
        )
    )
    status_user_b = _as_int(
        _first_present(
            evidence.get("status_user_b"),
            evidence.get("user_b_status"),
            _field_from_finding(finding, "status_user_b"),
        )
    )
    if {status_user_a, status_user_b} != {200, 404}:
        return False

    if _length_delta(evidence) < 500:
        return False

    if _collection_present(evidence.get("identifier_fields")):
        return False
    if _collection_present(evidence.get("ownership_indicators")):
        return False
    if has_strong_access_proof(evidence):
        return False

    return True


def _auth_diff_response_pair(evidence):
    status_user_a = _as_int(
        _first_present(evidence.get("status_user_a"), evidence.get("user_a_status"))
    )
    status_user_b = _as_int(
        _first_present(evidence.get("status_user_b"), evidence.get("user_b_status"))
    )
    user_a_response = {
        "status_code": status_user_a,
        "body": _first_present(
            evidence.get("user_a_body"),
            evidence.get("user_a_response_body"),
            evidence.get("user_a_body_preview"),
            "",
        ),
        "length": _first_present(evidence.get("user_a_length"), evidence.get("length_user_a")),
    }
    user_b_response = {
        "status_code": status_user_b,
        "body": _first_present(
            evidence.get("user_b_body"),
            evidence.get("user_b_response_body"),
            evidence.get("user_b_body_preview"),
            "",
        ),
        "length": _first_present(evidence.get("user_b_length"), evidence.get("length_user_b")),
    }

    if classify_response_status(status_user_a) == ACCESSIBLE:
        return user_b_response, user_a_response
    return user_a_response, user_b_response


def apply_auth_diff_false_positive_gate(finding):
    if not status_delta_without_ownership_proof(finding):
        return {"downgraded": False}

    evidence = dict(_finding_evidence(finding))
    baseline_response, candidate_response = _auth_diff_response_pair(evidence)
    validation = validate_access_bypass(
        str(_field_from_finding(finding, "url") or _field_from_finding(finding, "affected_url") or ""),
        baseline_response=baseline_response,
        candidate_response=candidate_response,
        evidence=evidence,
    )
    evidence["validation_status"] = "needs_manual_review"
    evidence["reportability"] = "internal_review"
    evidence["validation_reason"] = STATUS_DELTA_WITHOUT_OWNERSHIP_PROOF
    evidence["access_bypass_verdict"] = validation.get("verdict") or INSUFFICIENT_EVIDENCE
    evidence["access_bypass_reason"] = validation.get("reason")
    evidence["access_bypass_reportability"] = validation.get("reportability") or "internal_review"
    evidence["access_bypass_default_denial_detected"] = bool(
        validation.get("default_denial_detected")
    )
    evidence["protected_content_indicators"] = list(
        validation.get("protected_content_indicators") or []
    )
    evidence["ownership_indicators"] = list(validation.get("ownership_indicators") or [])
    _write_field_to_finding(finding, "evidence", evidence)
    _write_field_to_finding(finding, "validation_status", "needs_manual_review")
    _write_field_to_finding(finding, "reportability", "internal_review")
    _write_field_to_finding(finding, "validation_reason", STATUS_DELTA_WITHOUT_OWNERSHIP_PROOF)

    severity = str(_field_from_finding(finding, "severity") or "").strip().lower()
    if severity in {"critical", "high"}:
        _write_field_to_finding(finding, "severity", "Medium")

    return {
        "downgraded": True,
        "validation_status": "needs_manual_review",
        "reportability": "internal_review",
        "validation_reason": STATUS_DELTA_WITHOUT_OWNERSHIP_PROOF,
    }


class ExternalAccessBypassRunner:
    """Disabled extension point for future authorized external bypass tooling."""

    enabled = False

    def run(self, *args, **kwargs):
        return {
            "enabled": False,
            "reason": "external_access_bypass_runner_disabled",
            "results": [],
        }


def run_external_bypass_tool(*args, **kwargs):
    return ExternalAccessBypassRunner().run(*args, **kwargs)
