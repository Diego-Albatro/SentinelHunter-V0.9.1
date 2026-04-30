CLIENT_REPORTABLE = "client_reportable"
INTERNAL_REVIEW = "internal_review"
SUPPRESSED = "suppressed"
VALIDATED = "validated"


def _to_int(value, default=0):
    if isinstance(value, (list, tuple, set)):
        return len(value)
    try:
        return int(value)
    except Exception:
        return default


def _text(value):
    return str(value or "").strip().lower()


def _first_present(metadata, *keys):
    for key in keys:
        value = metadata.get(key)
        if value not in (None, ""):
            return value
    return None


def _finding_evidence(finding):
    evidence = finding.get("evidence")
    return evidence if isinstance(evidence, dict) else {}


def _finding_summary(finding):
    summary = finding.get("evidence_summary")
    return summary if isinstance(summary, dict) else {}


def _validation_status(finding):
    evidence = _finding_evidence(finding)
    summary = _finding_summary(finding)
    return _text(
        finding.get("validation_status")
        or evidence.get("validation_status")
        or summary.get("validation_status")
    )


def _reportability(finding):
    evidence = _finding_evidence(finding)
    summary = _finding_summary(finding)
    return _text(
        finding.get("reportability")
        or evidence.get("reportability")
        or summary.get("reportability")
    )


def _is_auth_finding(finding):
    haystack = " ".join(
        str(finding.get(key) or "")
        for key in ("vuln_type", "type", "title", "category")
    ).lower()
    return any(token in haystack for token in ("auth", "bola", "idor", "access_bypass"))


def _is_business_logic_finding(finding):
    return _text(finding.get("vuln_type") or finding.get("type")) == "business_logic_bug"


def _count_findings(findings):
    counts = {
        "validated_findings": 0,
        "validated_auth_findings": 0,
        "client_reportable_findings": 0,
        "internal_review_findings": 0,
        "suppressed_findings": 0,
        "auth_findings": 0,
    }

    for finding in list(findings or []):
        finding = dict(finding or {})
        validation_status = _validation_status(finding)
        reportability = _reportability(finding)

        if validation_status == VALIDATED:
            counts["validated_findings"] += 1
            if _is_auth_finding(finding):
                counts["validated_auth_findings"] += 1
        if reportability == CLIENT_REPORTABLE:
            counts["client_reportable_findings"] += 1
        elif reportability == INTERNAL_REVIEW:
            counts["internal_review_findings"] += 1
        elif reportability == SUPPRESSED:
            counts["suppressed_findings"] += 1

        if _is_auth_finding(finding):
            counts["auth_findings"] += 1

    return counts


def _input_quality(metadata):
    selected_urls = _to_int(_first_present(metadata, "selected_url_count", "urls_selected"), 0)
    params = _to_int(_first_present(metadata, "parameterized_url_candidates", "param_candidates"), 0)
    forms = _to_int(_first_present(metadata, "form_actions_discovered", "form_actions"), 0)
    api_candidates = sum([
        _to_int(_first_present(metadata, "api_like_candidates_discovered", "api_like_candidates"), 0),
        _to_int(metadata.get("js_endpoint_candidates"), 0),
        _to_int(metadata.get("external_script_endpoint_candidates_discovered"), 0),
        _to_int(metadata.get("inline_endpoint_candidates_discovered"), 0),
        _to_int(metadata.get("hydration_endpoint_candidates_discovered"), 0),
    ])
    business_logic_inputs = 1 if (
        metadata.get("business_logic_result")
        or metadata.get("business_logic_validation_result")
        or metadata.get("business_logic_manifest")
    ) else 0
    auth_surfaces = _to_int(metadata.get("authenticated_surface_count"), 0)
    actionable_inputs = params + forms + api_candidates + business_logic_inputs + auth_surfaces

    if selected_urls <= 1 and actionable_inputs == 0:
        return "none"
    if selected_urls < 3 or actionable_inputs == 0:
        return "low"
    if selected_urls >= 5 and actionable_inputs >= 2:
        return "high"
    return "medium"


def _business_logic_quality(metadata, findings):
    for finding in list(findings or []):
        finding = dict(finding or {})
        if _is_business_logic_finding(finding) and _reportability(finding) == CLIENT_REPORTABLE:
            return "confirmed"

    result = metadata.get("business_logic_result") or metadata.get("business_logic_validation_result")
    if not isinstance(result, dict):
        return "none"

    verdict = _text(result.get("verdict"))
    reportability = _text(result.get("reportability"))
    if verdict == "confirmed_business_logic_bug" and reportability == CLIENT_REPORTABLE:
        return "confirmed"
    if reportability == INTERNAL_REVIEW or verdict in ("insufficient_evidence", "interesting_variation", "likely_business_logic_bug"):
        return "internal_review"
    return "dry_run_only"


def _business_logic_blockers(metadata, business_logic_quality):
    result = metadata.get("business_logic_result") or metadata.get("business_logic_validation_result")
    blockers = []
    if business_logic_quality == "dry_run_only":
        blockers.append("business_logic_dry_run_only")
    if isinstance(result, dict) and _text(result.get("verdict")) == "insufficient_evidence":
        blockers.append("business_logic_insufficient_evidence")
    return blockers


def _endpoint_only_intent(metadata):
    targeting = _text(metadata.get("targeting"))
    return bool(
        metadata.get("endpoint_only")
        or metadata.get("exact_endpoint_only")
        or targeting == "exact endpoint only"
    )


def _report_confidence(discovery_quality, auth_quality, input_quality, counts, has_auth_findings):
    weak_discovery = discovery_quality in ("seed_only", "degraded")
    weak_auth = auth_quality in ("none", "weak", "partial")
    weak_input = input_quality in ("none", "low")

    if weak_discovery and weak_auth and weak_input:
        return "low"

    if (
        discovery_quality in ("strong", "normal")
        and input_quality == "high"
        and (not has_auth_findings or auth_quality == "strong")
        and (counts["client_reportable_findings"] > 0 or counts["validated_findings"] > 0)
    ):
        return "high"

    if input_quality in ("medium", "high") or counts["client_reportable_findings"] > 0:
        return "medium"

    return "low"


def _warnings(discovery_quality, auth_quality, input_quality, business_logic_quality):
    warnings = []
    if discovery_quality in ("seed_only", "degraded"):
        warnings.append(f"discovery_quality_{discovery_quality}")
    if auth_quality in ("none", "weak", "partial"):
        warnings.append(f"auth_quality_{auth_quality}")
    if input_quality in ("none", "low"):
        warnings.append(f"input_quality_{input_quality}")
    if business_logic_quality in ("dry_run_only", "internal_review"):
        warnings.append(f"business_logic_quality_{business_logic_quality}")
    return warnings


def build_report_quality_context(scan_metadata, findings):
    metadata = dict(scan_metadata or {})
    findings = [dict(finding or {}) for finding in list(findings or [])]
    counts = _count_findings(findings)

    discovery_quality = _text(metadata.get("discovery_quality")) or "unknown"
    auth_quality = _text(metadata.get("auth_quality")) or "none"
    input_quality = _input_quality(metadata)
    business_logic_quality = _business_logic_quality(metadata, findings)
    has_auth_findings = counts["auth_findings"] > 0 or _to_int(metadata.get("validated_auth_findings"), 0) > 0
    report_confidence = _report_confidence(
        discovery_quality,
        auth_quality,
        input_quality,
        counts,
        has_auth_findings,
    )

    blockers = []
    if discovery_quality == "seed_only" and not _endpoint_only_intent(metadata):
        blockers.append("discovery_seed_only")
    elif discovery_quality == "degraded":
        blockers.append("discovery_degraded")
    if has_auth_findings and auth_quality != "strong":
        blockers.append("auth_quality_not_strong")
    if input_quality in ("none", "low"):
        blockers.append("input_quality_low")
    if counts["client_reportable_findings"] <= 0 and counts["validated_findings"] <= 0:
        blockers.append("no_client_reportable_findings")
    blockers.extend(_business_logic_blockers(metadata, business_logic_quality))
    blockers = list(dict.fromkeys(blockers))

    has_reportable_or_validated = counts["client_reportable_findings"] > 0 or counts["validated_findings"] > 0
    client_ready = bool(
        has_reportable_or_validated
        and not blockers
        and report_confidence in ("medium", "high")
    )
    if client_ready:
        client_ready_reason = "client_reportable_validated_findings_with_sufficient_quality"
    elif blockers:
        client_ready_reason = "blocked_by_" + ",".join(blockers)
    else:
        client_ready_reason = "insufficient_report_quality"

    return {
        "discovery_quality": discovery_quality,
        "auth_quality": auth_quality,
        "input_quality": input_quality,
        "business_logic_quality": business_logic_quality,
        "report_confidence": report_confidence,
        "client_ready": client_ready,
        "client_ready_reason": client_ready_reason,
        "client_ready_blockers": blockers,
        "quality_warnings": _warnings(discovery_quality, auth_quality, input_quality, business_logic_quality),
        "validated_findings": counts["validated_findings"],
        "validated_auth_findings": counts["validated_auth_findings"],
        "client_reportable_findings": counts["client_reportable_findings"],
        "internal_review_findings": counts["internal_review_findings"],
        "suppressed_findings": counts["suppressed_findings"],
    }
