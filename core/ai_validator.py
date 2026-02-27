def calculate_confidence(vulnerability):
    if not isinstance(vulnerability, dict):
        raise TypeError("AI validator expects vulnerability dict")

    vuln_type = vulnerability.get("type", "").lower()

    if vuln_type == "sql injection":
        return 0.95
    if vuln_type == "xss":
        return 0.85
    if vuln_type == "command injection":
        return 0.90
    if vuln_type == "lfi":
        return 0.80
    if vuln_type == "ssrf":
        return 0.80
    if vuln_type == "csrf":
        return 0.60

    return 0.50
