def reduce_false_positives(vulnerabilities):
    """
    Basic heuristic AI filter:
    - Remove duplicates
    - Remove low severity noise
    """

    seen = set()
    filtered = []

    for vuln in vulnerabilities:
        key = (
            vuln["type"],
            vuln["parameter"],
            vuln["url"]
        )

        if key in seen:
            continue

        seen.add(key)

        # Optional: ignore Low severity
        if vuln["severity"] == "Low":
            continue

        filtered.append(vuln)

    return filtered
