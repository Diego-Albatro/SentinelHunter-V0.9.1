from urllib.parse import urlparse, urlencode, urlunparse
from difflib import SequenceMatcher
import re
from core.logger import log_info


class IDORDetector:

    OBJECT_PARAMS = {
        "id",
        "user_id",
        "uid",
        "account_id",
        "profile_id",
        "order_id",
        "customer_id"
    }
    SUCCESS_STATUSES = {200, 201, 202}
    DENIED_STATUSES = {401, 403}
    MIN_BODY_LEN = 40
    MIN_METADATA_SIMILARITY = 0.55
    MIN_CONFIRMED_SIMILARITY = 0.65
    MAX_CONFIRMED_SIMILARITY = 0.98
    AUTH_BLOCKER_KEYWORDS = (
        "sign in",
        "log in",
        "login",
        "unauthorized",
        "access denied",
        "forbidden"
    )
    SENSITIVE_LABELS = (
        "email",
        "username",
        "account",
        "customer",
        "order",
        "invoice",
        "profile",
        "phone",
        "address",
        "name"
    )
    EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)

    @classmethod
    def should_test(cls, param):
        return param.lower() in cls.OBJECT_PARAMS

    @classmethod
    def build_url(cls, parsed, params):
        return urlunparse(parsed._replace(
            query=urlencode(params, doseq=True)
        ))

    @staticmethod
    def similarity(a, b):
        return SequenceMatcher(None, a, b).ratio()

    @classmethod
    def _normalize_body(cls, body):

        if not body:
            return ""

        normalized = " ".join(body.split())
        normalized = re.sub(r"[a-f0-9]{32,}", "", normalized, flags=re.IGNORECASE)

        return normalized

    @classmethod
    def _status_code(cls, response):
        return int((response or {}).get("status_code") or 0)

    @classmethod
    def _is_success(cls, response):
        return cls._status_code(response) in cls.SUCCESS_STATUSES

    @classmethod
    def _has_auth_blocker(cls, body):
        lowered = (body or "").lower()
        return any(keyword in lowered for keyword in cls.AUTH_BLOCKER_KEYWORDS)

    @classmethod
    def _is_denied(cls, response):
        if not response:
            return True

        if cls._status_code(response) in cls.DENIED_STATUSES:
            return True

        return cls._has_auth_blocker(response.get("body", ""))

    @classmethod
    def _candidate_labels(cls, param):
        lowered = (param or "").lower()
        labels = {lowered, "id"}

        if lowered.endswith("_id"):
            labels.add(lowered[:-3])
        else:
            labels.add(f"{lowered}_id")

        return {label for label in labels if label}

    @classmethod
    def _find_object_context_label(cls, body, param, value):
        if not body or value is None:
            return None

        text = body[:20000]
        value_text = str(value)

        for label in cls._candidate_labels(param):
            pattern = re.compile(
                rf"(?i)\b{re.escape(label)}\b[^A-Za-z0-9]{{0,12}}{re.escape(value_text)}\b"
            )

            if pattern.search(text):
                return label

        return None

    @classmethod
    def _extract_emails(cls, body):
        return sorted(set(match.lower() for match in cls.EMAIL_PATTERN.findall(body or "")))

    @classmethod
    def _extract_labeled_values(cls, body):
        values = {}
        text = body[:20000] if body else ""

        for label in cls.SENSITIVE_LABELS:
            patterns = [
                re.compile(
                    rf"(?i)[\"']?{re.escape(label)}[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9@._:/# -]{{3,80}})"
                ),
                re.compile(
                    rf"(?i)\b{re.escape(label)}\b[^A-Za-z0-9]{{0,8}}([A-Za-z0-9@._:/#-]{{3,80}})"
                )
            ]

            for pattern in patterns:
                match = pattern.search(text)
                if not match:
                    continue

                candidate = match.group(1).strip(" '\"")
                if len(candidate) < 3:
                    continue

                values[label] = candidate
                break

        return values

    @classmethod
    def _changed_sensitive_fields(cls, baseline_body, test_body):
        changed = []
        baseline_values = cls._extract_labeled_values(baseline_body)
        test_values = cls._extract_labeled_values(test_body)

        for label in cls.SENSITIVE_LABELS:
            baseline_value = baseline_values.get(label)
            test_value = test_values.get(label)

            if baseline_value and test_value and baseline_value != test_value:
                changed.append(label)

        baseline_emails = cls._extract_emails(baseline_body)
        test_emails = cls._extract_emails(test_body)

        if baseline_emails and test_emails and baseline_emails != test_emails:
            changed.append("email")

        return sorted(set(changed))

    @classmethod
    def _authenticated_context(cls, auth_response, guest_response):
        return cls._is_success(auth_response) and cls._is_denied(guest_response)

    @classmethod
    def _build_evidence(cls, param, baseline_object, test_object, changed_fields, context_label):
        changed_summary = ", ".join(changed_fields) if changed_fields else "sensitive field delta"
        return (
            f"authenticated alternate object access changed {context_label or param} "
            f"from {baseline_object} to {test_object} with changed fields: {changed_summary}"
        )

    @classmethod
    def _log_summary(cls, param, confirmed, metadata, auth_context):
        log_info(
            f"[IDOR] Validation summary: param={param} | "
            f"confirmed={confirmed} | metadata={metadata} | auth_context={int(bool(auth_context))}"
        )

    @classmethod
    def test(cls, target, parsed, base_params, param, request_engine):

        if not cls.should_test(param):
            return None

        try:

            log_info(f"[IDOR] Testing parameter: {param}")

            # Use a cheap cloned engine so IDOR cannot stall the whole stage
            idor_engine = request_engine.clone()
            idor_engine.timeout = min(getattr(request_engine, "timeout", 10), 4)
            idor_engine.retries = 0

            guest_engine = request_engine.clone()
            guest_engine.timeout = min(getattr(request_engine, "timeout", 10), 4)
            guest_engine.retries = 0

            try:
                guest_engine.clear_cookies()
            except Exception:
                pass

            # ---------------------------------------
            # Baseline request
            # Use the real object value from the target when available.
            # ---------------------------------------
            original_value = None

            try:
                if param in base_params and base_params[param]:
                    original_value = str(base_params[param][0])
            except Exception:
                original_value = None

            if original_value and original_value.isdigit():
                baseline_object = original_value
                test_object = str(int(original_value) + 1)
            else:
                baseline_object = original_value or "1"
                test_object = "2" if baseline_object != "2" else "1"

            baseline_params = dict(base_params)
            baseline_params[param] = [baseline_object]
            baseline_url = cls.build_url(parsed, baseline_params)

            baseline_response = idor_engine.get(
                baseline_url,
                use_cache=False
            )

            guest_baseline_response = guest_engine.get(
                baseline_url,
                use_cache=False
            )

            if not baseline_response:
                log_info("[IDOR] Skipping: baseline response missing")
                cls._log_summary(param, 0, 0, False)
                return None

            if baseline_response.get("error"):
                log_info(f"[IDOR] Skipping: baseline error={baseline_response.get('error')}")
                cls._log_summary(param, 0, 0, False)
                return None

            baseline_body = baseline_response.get("body", "")
            baseline_status = baseline_response.get("status_code", 0)
            normalized_baseline = cls._normalize_body(baseline_body)

            # ---------------------------------------
            # Second object request
            # ---------------------------------------
            test_params = dict(base_params)
            test_params[param] = [test_object]

            test_url = cls.build_url(parsed, test_params)

            test_response = idor_engine.get(
                test_url,
                use_cache=False
            )

            guest_test_response = guest_engine.get(
                test_url,
                use_cache=False
            )

            if not test_response:
                log_info("[IDOR] Skipping: test response missing")
                cls._log_summary(param, 0, 0, cls._authenticated_context(baseline_response, guest_baseline_response))
                return None

            if test_response.get("error"):
                log_info(f"[IDOR] Skipping: test error={test_response.get('error')}")
                cls._log_summary(param, 0, 0, cls._authenticated_context(baseline_response, guest_baseline_response))
                return None

            test_body = test_response.get("body", "")
            test_status = test_response.get("status_code", 0)
            normalized_test = cls._normalize_body(test_body)
            auth_context = cls._authenticated_context(
                baseline_response,
                guest_baseline_response
            )

            # ---------------------------------------
            # Basic sanity checks
            # ---------------------------------------
            if len(normalized_baseline) < cls.MIN_BODY_LEN or len(normalized_test) < cls.MIN_BODY_LEN:
                log_info(
                    f"[IDOR] Skipping: short bodies baseline_len={len(normalized_baseline)} "
                    f"test_len={len(normalized_test)}"
                )
                cls._log_summary(param, 0, 0, auth_context)
                return None

            if normalized_baseline == normalized_test:
                log_info("[IDOR] Skipping: identical normalized bodies")
                cls._log_summary(param, 0, 0, auth_context)
                return None

            similarity = cls.similarity(
                normalized_baseline[:15000],
                normalized_test[:15000]
            )
            guest_baseline_status = cls._status_code(guest_baseline_response)
            guest_test_status = cls._status_code(guest_test_response)
            guest_test_denied = cls._is_denied(guest_test_response)
            baseline_context_label = cls._find_object_context_label(
                normalized_baseline,
                param,
                baseline_object
            )
            test_context_label = cls._find_object_context_label(
                normalized_test,
                param,
                test_object
            )
            changed_sensitive_fields = cls._changed_sensitive_fields(
                normalized_baseline,
                normalized_test
            )

            log_info(
                f"[IDOR] baseline={baseline_object} test={test_object} "
                f"baseline_status={baseline_status} test_status={test_status} "
                f"guest_baseline_status={guest_baseline_status} guest_test_status={guest_test_status} "
                f"baseline_len={len(normalized_baseline)} test_len={len(normalized_test)} "
                f"similarity={similarity:.2f} "
                f"context={int(bool(baseline_context_label and test_context_label))} "
                f"sensitive={','.join(changed_sensitive_fields) or 'none'}"
            )

            if baseline_status != test_status:
                log_info(
                    f"[IDOR] Candidate rejected for param={param}: "
                    f"status mismatch baseline_status={baseline_status} test_status={test_status}"
                )
                cls._log_summary(param, 0, 0, auth_context)
                return None

            if not cls._is_success(baseline_response) or not cls._is_success(test_response):
                log_info(
                    f"[IDOR] Candidate rejected for param={param}: "
                    f"authenticated responses not both successful"
                )
                cls._log_summary(param, 0, 0, auth_context)
                return None

            object_context_changed = bool(
                baseline_context_label
                and test_context_label
                and baseline_context_label == test_context_label
            )

            if (
                auth_context
                and guest_test_denied
                and object_context_changed
                and changed_sensitive_fields
                and cls.MIN_CONFIRMED_SIMILARITY <= similarity <= cls.MAX_CONFIRMED_SIMILARITY
            ):
                evidence = cls._build_evidence(
                    param,
                    baseline_object,
                    test_object,
                    changed_sensitive_fields,
                    test_context_label
                )
                baseline_length = len(normalized_baseline)
                test_length = len(normalized_test)
                length_delta = abs(baseline_length - test_length)

                log_info(f"[IDOR] Confirmed sensitive object-access change for param={param}")
                cls._log_summary(param, 1, 0, auth_context)

                return {
                    "type": "idor",
                    "param": param,
                    "url": test_url,
                    "payload": test_object,
                    "evidence": {
                        "summary": evidence,
                        "tested_value": test_object,
                        "status": test_status,
                        "user_a_status": baseline_status,
                        "user_b_status": test_status,
                        "status_user_a": baseline_status,
                        "status_user_b": test_status,
                        "user_a_length": baseline_length,
                        "user_b_length": test_length,
                        "length_delta": length_delta,
                        "length_difference": length_delta,
                        "similarity": round(similarity, 4),
                        "auth_context_validation": "authenticated_guest_denied"
                    },
                    "confidence": 0.9
                }

            if not auth_context:
                log_info(f"[IDOR] Candidate rejected for param={param}: guest baseline did not prove auth boundary")
            elif not guest_test_denied:
                log_info(f"[IDOR] Candidate rejected for param={param}: guest control did not deny alternate object")
            elif not object_context_changed:
                log_info(f"[IDOR] Candidate rejected for param={param}: no explicit object-context change observed")
            elif not changed_sensitive_fields:
                log_info(f"[IDOR] Candidate rejected for param={param}: no changed sensitive fields observed")
            else:
                log_info(
                    f"[IDOR] Candidate rejected for param={param}: "
                    f"similarity outside confirmed range ({similarity:.2f})"
                )

            if object_context_changed and cls.MIN_METADATA_SIMILARITY <= similarity < 0.995:
                evidence = (
                    f"object-like parameter {param} changed {test_context_label or param} "
                    f"from {baseline_object} to {test_object} without confirmed sensitive access proof"
                )
                cls._log_summary(param, 0, 1, auth_context)
                return {
                    "type": "idor_possible",
                    "param": param,
                    "url": test_url,
                    "payload": test_object,
                    "evidence": evidence
                }

        except Exception:
            pass

        cls._log_summary(param, 0, 0, False)
        return None

