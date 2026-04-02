from urllib.parse import parse_qsl, urlparse


def is_idor_candidate(param_name: str) -> bool:
    p = (param_name or "").lower()
    return p in {
        "id", "user", "user_id", "account", "account_id",
        "order", "order_id", "cart", "item", "product",
        "profile", "uid"
    }


def generate_idor_variants(value: str) -> list:
    variants = []
    raw_value = str(value or "")

    if raw_value.isdigit():
        num = int(raw_value)
        variants.extend([
            str(num + 1),
            str(num + 2),
            str(max(1, num - 1)),
            "1",
            "999999"
        ])
    else:
        variants.extend([
            "1",
            "2",
            "admin",
            "test"
        ])

    deduped = []
    seen = set()
    for variant in variants:
        if variant in seen:
            continue
        seen.add(variant)
        deduped.append(variant)

    return deduped[:5]


def _coerce_param_value(value):
    if isinstance(value, list):
        if not value:
            return ""
        return str(value[0] or "")

    return str(value or "")


def _extract_response_shape(resp):
    if isinstance(resp, dict):
        body = resp.get("body", "") or resp.get("text", "") or ""
        return resp.get("status_code"), len(body)

    return getattr(resp, "status_code", None), len(getattr(resp, "text", "") or "")


def replay_idor_requests(url: str, params: dict, request_func):
    findings = []
    normalized_params = dict(params or {})

    if len(normalized_params) > 5:
        return findings

    parsed = urlparse(str(url or ""))
    if parsed.query:
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            normalized_params.setdefault(key, value)

    failed_attempts = 0

    for key, value in normalized_params.items():
        if not is_idor_candidate(key):
            continue

        variants = generate_idor_variants(_coerce_param_value(value))

        for variant in variants:
            mutated = dict(normalized_params)
            mutated[key] = variant

            try:
                resp = request_func(url, params=mutated)
            except Exception:
                failed_attempts += 1
                if failed_attempts >= 3:
                    return findings
                continue

            if resp is None:
                failed_attempts += 1
                if failed_attempts >= 3:
                    return findings
                continue

            failed_attempts = 0
            status_code, body_length = _extract_response_shape(resp)

            findings.append({
                "param": key,
                "value": variant,
                "status": status_code,
                "length": body_length
            })

    return findings
