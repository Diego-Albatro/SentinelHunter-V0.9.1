# threat_intel.py

import random


# Simulated threat intelligence database
CVE_DATABASE = {
    "SQL Injection": {
        "cve": "CVE-2023-XXXX",
        "cwe": "CWE-89",
        "exploit_available": True,
        "threat_multiplier": 1.3
    },
    "Cross-Site Scripting": {
        "cve": "CVE-2022-XXXX",
        "cwe": "CWE-79",
        "exploit_available": True,
        "threat_multiplier": 1.2
    }
}


def enrich_vulnerability(vuln):

    vuln_type = vuln["type"]

    intel = CVE_DATABASE.get(vuln_type)

    if not intel:
        vuln["cve"] = "N/A"
        vuln["cwe"] = "N/A"
        vuln["exploit_available"] = False
        vuln["threat_score"] = vuln["base_score"]
        return vuln

    vuln["cve"] = intel["cve"]
    vuln["cwe"] = intel["cwe"]
    vuln["exploit_available"] = intel["exploit_available"]

    # Adjust threat score
    vuln["threat_score"] = round(
        vuln["base_score"] * intel["threat_multiplier"],
        2
    )

    return vuln
