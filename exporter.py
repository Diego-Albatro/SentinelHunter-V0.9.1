import json
import os
from datetime import datetime


def export_to_json(target, vulnerabilities):

    filename = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    data = {
        "target": target,
        "total_findings": len(vulnerabilities),
        "vulnerabilities": []
    }

    for vuln in vulnerabilities:
        vuln_type, severity, param, url, score = vuln

        data["vulnerabilities"].append({
            "type": vuln_type,
            "severity": severity,
            "parameter": param,
            "url": url,
            "cvss": score
        })

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

    return os.path.abspath(filename)
