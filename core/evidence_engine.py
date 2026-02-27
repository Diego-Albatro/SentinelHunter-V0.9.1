"""
Evidence Tracking Engine
Stores technical proof for each finding.
"""


def attach_evidence(finding, payload=None, response_time=None, reason=None):
    """
    Enrich finding with technical evidence.

    Args:
        finding (dict)
        payload (str)
        response_time (float)
        reason (str)

    Returns:
        dict
    """

    if not isinstance(finding, dict):
        raise TypeError("Finding must be dict")

    finding["evidence"] = {
        "payload": payload,
        "response_time": response_time,
        "reason": reason
    }

    return finding
