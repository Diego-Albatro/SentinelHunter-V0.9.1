"""
Deduplication Engine
Removes duplicate findings based on
(type + url + parameter)
"""


def deduplicate_findings(findings):
    """
    Remove duplicate findings.

    Args:
        findings (list[dict])

    Returns:
        list[dict]
    """

    if not isinstance(findings, list):
        raise TypeError("findings must be list")

    unique = {}
    cleaned = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        key = (
            finding.get("type"),
            finding.get("url"),
            finding.get("parameter")
        )

        if key not in unique:
            unique[key] = True
            cleaned.append(finding)

    return cleaned
