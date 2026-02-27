VULN_TYPE_MAP = {
    "sql injection": "critical",
    "command injection": "critical",
    "xss": "high",
    "lfi": "high",
    "ssrf": "high",
    "csrf": "medium"
}

SEVERITY_SCORE = {
    "critical": 5.0,
    "high": 4.0,
    "medium": 3.0,
    "low": 2.0
}


def get_base_score(value):
    if not isinstance(value, str):
        raise TypeError("get_base_score expects string")

    value = value.lower().strip()

    if value in VULN_TYPE_MAP:
        severity = VULN_TYPE_MAP[value]
        return SEVERITY_SCORE[severity]

    if value in SEVERITY_SCORE:
        return SEVERITY_SCORE[value]

    raise ValueError(f"Unknown vulnerability or severity: {value}")


def calculate_risk(base_score, confidence):
    return round(base_score * confidence, 2)