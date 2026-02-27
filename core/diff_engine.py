# core/diff_engine.py

from core.database import get_scan_vulnerabilities


def normalize(records):
    """
    Convert DB tuples into structured dictionaries.
    """
    normalized = []

    for r in records:
        normalized.append({
            "type": r[0],
            "severity": r[1],
            "parameter": r[2],
            "url": r[3],
            "confidence": r[4],
            "risk_score": r[5]
        })

    return normalized


def fingerprint(vuln):
    """
    Unique fingerprint for comparison.
    """
    return (
        vuln["type"],
        vuln["parameter"],
        vuln["url"]
    )


def compare_scans(old_scan_id, new_scan_id):
    """
    Enterprise-grade diff comparison.
    """

    old_raw = get_scan_vulnerabilities(old_scan_id)
    new_raw = get_scan_vulnerabilities(new_scan_id)

    old = normalize(old_raw)
    new = normalize(new_raw)

    old_map = {fingerprint(v): v for v in old}
    new_map = {fingerprint(v): v for v in new}

    old_keys = set(old_map.keys())
    new_keys = set(new_map.keys())

    new_findings = [new_map[k] for k in new_keys - old_keys]
    resolved_findings = [old_map[k] for k in old_keys - new_keys]
    unchanged_findings = [new_map[k] for k in new_keys & old_keys]

    return {
        "new": sorted(new_findings, key=lambda x: x["risk_score"], reverse=True),
        "resolved": sorted(resolved_findings, key=lambda x: x["risk_score"], reverse=True),
        "unchanged": sorted(unchanged_findings, key=lambda x: x["risk_score"], reverse=True)
    }
