from dataclasses import dataclass, field


REQUIRED_MANIFEST_FIELDS = (
    "workflow",
    "rule",
    "target",
    "method",
    "expected_behavior",
    "evidence_required",
)
OPTIONAL_MANIFEST_FIELDS = (
    "test_accounts",
    "safe_test_coupon",
    "max_replays",
    "state_fields",
    "notes",
    "authorization_scope",
)
SUPPORTED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
SUPPORTED_WORKFLOWS = {
    "coupon_reuse_check",
    "workflow_step_order_check",
    "state_transition_check",
    "quantity_price_tampering_check",
    "trial_or_limit_abuse_check",
}
MAX_SAFE_REPLAYS = 3


@dataclass
class BusinessLogicManifest:
    workflow: str
    rule: str
    target: str
    method: str
    expected_behavior: str
    evidence_required: list
    test_accounts: list = field(default_factory=list)
    safe_test_coupon: str = ""
    max_replays: int = 0
    state_fields: list = field(default_factory=list)
    notes: str = ""
    authorization_scope: str = ""

    def as_dict(self):
        data = {
            "workflow": self.workflow,
            "rule": self.rule,
            "target": self.target,
            "method": self.method,
            "expected_behavior": self.expected_behavior,
            "evidence_required": list(self.evidence_required),
        }
        for key in OPTIONAL_MANIFEST_FIELDS:
            value = getattr(self, key)
            if value not in (None, "", []):
                data[key] = value
        return data


def _error(field, message):
    return {"field": field, "message": message}


def _warning(field, message):
    return {"field": field, "message": message}


def _is_non_empty_text(value):
    return isinstance(value, str) and bool(value.strip())


def _normalized_evidence_required(value):
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if str(item or "").strip()]


def validate_business_logic_manifest(data):
    errors = []
    warnings = []

    if not isinstance(data, dict):
        return {
            "ok": False,
            "errors": [_error("manifest", "manifest_must_be_dict")],
            "warnings": [],
            "manifest": {},
        }

    for field_name in REQUIRED_MANIFEST_FIELDS:
        if field_name not in data:
            errors.append(_error(field_name, "required_field_missing"))

    workflow = str(data.get("workflow") or "").strip()
    if not workflow:
        errors.append(_error("workflow", "workflow_must_be_non_empty"))
    elif workflow not in SUPPORTED_WORKFLOWS:
        warnings.append(_warning("workflow", "workflow_not_in_supported_examples"))

    rule = str(data.get("rule") or "").strip()
    if not rule:
        errors.append(_error("rule", "rule_must_be_non_empty"))

    target = str(data.get("target") or "").strip()
    if not target:
        errors.append(_error("target", "target_must_be_present"))

    method = str(data.get("method") or "").strip().upper()
    if not method:
        errors.append(_error("method", "method_must_be_present"))
    elif method not in SUPPORTED_METHODS:
        errors.append(_error("method", "method_must_be_supported_http_method"))

    expected_behavior = str(data.get("expected_behavior") or "").strip()
    if not expected_behavior:
        errors.append(_error("expected_behavior", "expected_behavior_must_be_non_empty"))

    evidence_required = _normalized_evidence_required(data.get("evidence_required"))
    if not evidence_required:
        errors.append(_error("evidence_required", "evidence_required_must_be_non_empty_list"))

    if workflow == "coupon_reuse_check" and not str(data.get("safe_test_coupon") or "").strip():
        warnings.append(_warning("safe_test_coupon", "safe_test_coupon_recommended_for_coupon_reuse_check"))
    if workflow == "coupon_reuse_check":
        warnings.append(_warning("workflow", "dry_run_only_no_coupon_bruteforce_or_live_replay"))

    max_replays = data.get("max_replays", 0)
    if max_replays in (None, ""):
        max_replays = 0
    try:
        normalized_max_replays = int(max_replays)
    except Exception:
        normalized_max_replays = None

    if normalized_max_replays is None:
        errors.append(_error("max_replays", "max_replays_must_be_integer"))
        normalized_max_replays = 0
    elif normalized_max_replays < 0:
        errors.append(_error("max_replays", "max_replays_must_be_non_negative"))
    elif normalized_max_replays > MAX_SAFE_REPLAYS:
        errors.append(_error("max_replays", "max_replays_must_be_small"))

    normalized = {}
    if not errors:
        manifest = BusinessLogicManifest(
            workflow=workflow,
            rule=rule,
            target=target,
            method=method,
            expected_behavior=expected_behavior,
            evidence_required=evidence_required,
            test_accounts=list(data.get("test_accounts") or []),
            safe_test_coupon=str(data.get("safe_test_coupon") or "").strip(),
            max_replays=normalized_max_replays,
            state_fields=list(data.get("state_fields") or []),
            notes=str(data.get("notes") or "").strip(),
            authorization_scope=str(data.get("authorization_scope") or "").strip(),
        )
        normalized = manifest.as_dict()

    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "manifest": normalized,
    }


def parse_business_logic_manifest(data):
    return validate_business_logic_manifest(data)
