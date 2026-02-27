from collections import defaultdict


def deduplicate_findings(vulnerabilities):
    """
    Groups findings by (type, severity, parameter)
    Returns structured grouped findings.
    """

    grouped = defaultdict(list)

    for vuln in vulnerabilities:
        vuln_type, severity, parameter, url = vuln
        key = (vuln_type, severity, parameter)
        grouped[key].append(url)

    cleaned = []

    for (vuln_type, severity, parameter), urls in grouped.items():
        cleaned.append({
            "type": vuln_type,
            "severity": severity,
            "parameter": parameter,
            "count": len(urls),
            "urls": urls
        })

    return cleaned
