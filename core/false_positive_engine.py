"""
False Positive Suppression Engine
Removes obvious false positives based on simple heuristics.
"""


def suppress_false_positives(findings):
    """
    Remove likely false positives.

    Args:
        findings (list[dict])

    Returns:
        list[dict]
    """

    if not isinstance(findings, list):
        raise TypeError("findings must be list")

    filtered = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        # Example suppression rules:

        # Ignore low-confidence findings
        if finding.get("confidence", 0) < 0.5:
            continue

        # Ignore empty URLs
        if not finding.get("url"):
            continue

        filtered.append(finding)

    return filtered
