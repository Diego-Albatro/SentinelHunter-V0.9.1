VALID_AUTH_CONTEXT = "VALID_AUTH_CONTEXT"

AUTH_QUALITY_NONE = "none"
AUTH_QUALITY_WEAK = "weak"
AUTH_QUALITY_PARTIAL = "partial"
AUTH_QUALITY_STRONG = "strong"

AUTH_PREFLIGHT_NOT_STRONG = "auth_preflight_not_strong"


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _as_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default


def _truthy(value):
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "y"}


def _normalize_label(value):
    return str(value or "").strip().upper()


def _context_exists(auth_context_profiles, available_contexts, sanity, context_name):
    profiles = _as_dict(auth_context_profiles)
    available = {str(item or "").strip().lower() for item in list(available_contexts or [])}
    sanity = _as_dict(sanity)

    if context_name == "user_a":
        if sanity.get("has_user_a") is not None:
            return bool(sanity.get("has_user_a"))
        if "authenticated (user a)" in available or "user_a" in available or "user a" in available:
            return True
        profile = _as_dict(profiles.get("user_a"))
    else:
        if sanity.get("has_user_b") is not None:
            return bool(sanity.get("has_user_b"))
        if "authenticated (user b)" in available or "user_b" in available or "user b" in available:
            return True
        profile = _as_dict(profiles.get("user_b"))

    return bool(
        profile.get("headers")
        or profile.get("authorization")
        or profile.get("cookies")
    )


def _metrics_count(sanity, context_name, field):
    metrics = _as_dict(_as_dict(sanity).get(f"{context_name}_metrics"))
    return _as_int(metrics.get(field), default=0)


def _recommendation_for(reasons):
    reasons = set(reasons or [])
    if "no_auth_contexts" in reasons:
        return "Provide distinct User A and User B authenticated contexts before trusting BOLA/auth-diff results."
    if "missing_user_a_context" in reasons or "missing_user_b_context" in reasons:
        return "Provide both User A and User B authenticated contexts for a client-ready BOLA/IDOR audit."
    if "user_contexts_not_distinct" in reasons:
        return "Use two different authenticated users and verify their responses differ on protected surfaces."
    if "no_authenticated_surface_observed" in reasons:
        return "Add or discover at least one protected/authenticated endpoint before treating auth findings as strong."
    if "no_user_specific_markers" in reasons:
        return "Confirm user-specific or protected-content markers before promoting auth findings."
    if "strong_multi_context_auth_observed" in reasons:
        return "Auth preflight passed; continue to require ownership/protected-content proof before client reporting."
    return "Review auth context quality before treating auth findings as client-ready."


def evaluate_auth_preflight(
    auth_context_profiles=None,
    auth_context_sanity=None,
    available_contexts=None,
    authenticated_surface_count=None,
    sensitive_endpoint_count=None,
    user_specific_marker_count=None,
):
    sanity = _as_dict(auth_context_sanity)
    has_user_a = _context_exists(auth_context_profiles, available_contexts, sanity, "user_a")
    has_user_b = _context_exists(auth_context_profiles, available_contexts, sanity, "user_b")

    user_a_label = _normalize_label(
        sanity.get("user_a_classification")
        or sanity.get("user_a_status")
    )
    user_b_label = _normalize_label(
        sanity.get("user_b_classification")
        or sanity.get("user_b_status")
    )

    user_a_valid = has_user_a and user_a_label == VALID_AUTH_CONTEXT
    user_b_valid = has_user_b and user_b_label == VALID_AUTH_CONTEXT
    user_a_distinct = _truthy(sanity.get("user_a_distinct"))
    user_b_distinct = _truthy(sanity.get("user_b_distinct"))
    user_a_vs_user_b_distinct = _truthy(
        sanity.get("user_a_vs_user_b_distinct")
        if sanity.get("user_a_vs_user_b_distinct") is not None
        else sanity.get("users_distinct_from_each_other")
    )

    if authenticated_surface_count is None:
        authenticated_surface_count = (
            _metrics_count(sanity, "user_a", "protected_success_count")
            + _metrics_count(sanity, "user_b", "protected_success_count")
        )
    if sensitive_endpoint_count is None:
        sensitive_endpoint_count = _as_int(sanity.get("checked_endpoints"), default=0)
    if user_specific_marker_count is None:
        user_specific_marker_count = (
            _metrics_count(sanity, "user_a", "distinct_response_count")
            + _metrics_count(sanity, "user_b", "distinct_response_count")
            + (1 if user_a_vs_user_b_distinct else 0)
        )

    authenticated_surface_count = _as_int(authenticated_surface_count, default=0)
    sensitive_endpoint_count = _as_int(sensitive_endpoint_count, default=0)
    user_specific_marker_count = _as_int(user_specific_marker_count, default=0)

    reasons = []
    if not has_user_a and not has_user_b:
        reasons.append("no_auth_contexts")
    else:
        if not has_user_a:
            reasons.append("missing_user_a_context")
        if not has_user_b:
            reasons.append("missing_user_b_context")

    if has_user_a and not user_a_valid:
        reasons.append("user_a_weak_or_invalid")
    if has_user_b and not user_b_valid:
        reasons.append("user_b_weak_or_invalid")
    if has_user_a and has_user_b and not user_a_vs_user_b_distinct:
        reasons.append("user_contexts_not_distinct")
    if authenticated_surface_count <= 0:
        reasons.append("no_authenticated_surface_observed")
    if user_specific_marker_count <= 0:
        reasons.append("no_user_specific_markers")

    strong = bool(
        user_a_valid
        and user_b_valid
        and user_a_distinct
        and user_b_distinct
        and user_a_vs_user_b_distinct
        and authenticated_surface_count > 0
        and (sensitive_endpoint_count > 0 or user_specific_marker_count > 0)
        and user_specific_marker_count > 0
    )

    if strong:
        auth_quality = AUTH_QUALITY_STRONG
        reasons = ["strong_multi_context_auth_observed"]
    elif not has_user_a and not has_user_b:
        auth_quality = AUTH_QUALITY_NONE
    elif user_a_valid or user_b_valid:
        auth_quality = AUTH_QUALITY_PARTIAL
    else:
        auth_quality = AUTH_QUALITY_WEAK

    return {
        "auth_quality": auth_quality,
        "auth_preflight_passed": auth_quality == AUTH_QUALITY_STRONG,
        "user_a_valid": bool(user_a_valid),
        "user_b_valid": bool(user_b_valid),
        "user_a_distinct": bool(user_a_distinct),
        "user_b_distinct": bool(user_b_distinct),
        "user_a_vs_user_b_distinct": bool(user_a_vs_user_b_distinct),
        "authenticated_surface_count": authenticated_surface_count,
        "sensitive_endpoint_count": sensitive_endpoint_count,
        "user_specific_marker_count": user_specific_marker_count,
        "reasons": list(dict.fromkeys(reasons)),
        "recommendation": _recommendation_for(reasons),
    }


def auth_preflight_fields(preflight_result):
    result = _as_dict(preflight_result)
    return {
        "auth_quality": result.get("auth_quality") or AUTH_QUALITY_NONE,
        "auth_preflight_passed": bool(result.get("auth_preflight_passed")),
        "auth_preflight_reasons": list(result.get("reasons") or []),
        "authenticated_surface_count": _as_int(result.get("authenticated_surface_count"), default=0),
        "sensitive_endpoint_count": _as_int(result.get("sensitive_endpoint_count"), default=0),
        "user_specific_marker_count": _as_int(result.get("user_specific_marker_count"), default=0),
        "auth_preflight_recommendation": result.get("recommendation") or _recommendation_for([]),
    }


def auth_preflight_allows_client_reportable(preflight_result):
    return bool(_as_dict(preflight_result).get("auth_preflight_passed"))
