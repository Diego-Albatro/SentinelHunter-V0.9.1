# Simplified CVSS Base Score Mapping
# (Expandable to full vector calculation later)

CVSS_MAPPING = {
    "Reflected XSS": 6.1,
    "SQL Injection": 9.8,
    "Blind SQL Injection": 9.0,
    "Missing Security Header": 3.7,
    "Clickjacking": 4.3,
    "WAF Detected": 0.0
}


def calculate_cvss(vuln_type):
    """
    Returns CVSS base score for known vulnerability types.
    Defaults to Medium-level score if unknown.
    """
    return CVSS_MAPPING.get(vuln_type, 5.0)


def severity_from_score(score):
    if score >= 9.0:
        return "Critical"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    elif score > 0:
        return "Low"
    else:
        return "Info"
