# =========================
# SentinelHunter Knowledge Base
# =========================

VULN_DB = {

    "Reflected XSS": {
        "category": "Injection",
        "cwe": "CWE-79",
        "owasp": "A03:2021 - Injection",
        "description": "User input is reflected in the HTTP response without proper sanitization or encoding.",
        "impact": "An attacker can execute arbitrary JavaScript in a victim's browser, leading to session hijacking or data theft.",
        "remediation": "Implement context-aware output encoding and deploy a strict Content Security Policy (CSP).",
        "reference": "https://owasp.org/www-community/attacks/xss/"
    },

    "SQL Injection": {
        "category": "Injection",
        "cwe": "CWE-89",
        "owasp": "A03:2021 - Injection",
        "description": "Application constructs SQL queries using unsanitized user input.",
        "impact": "Attackers can read, modify, or delete database contents and potentially gain full system access.",
        "remediation": "Use parameterized queries (prepared statements) and ORM frameworks.",
        "reference": "https://owasp.org/www-community/attacks/SQL_Injection"
    },

    "Blind SQL Injection": {
        "category": "Injection",
        "cwe": "CWE-89",
        "owasp": "A03:2021 - Injection",
        "description": "The application processes injected SQL queries without returning visible database errors.",
        "impact": "Attackers can extract database information using timing or boolean-based inference techniques.",
        "remediation": "Use parameterized queries and implement strict input validation.",
        "reference": "https://owasp.org/www-community/attacks/Blind_SQL_Injection"
    },

    "Clickjacking": {
        "category": "UI Redress",
        "cwe": "CWE-1021",
        "owasp": "A05:2021 - Security Misconfiguration",
        "description": "Application does not prevent framing, allowing malicious sites to embed it in invisible iframes.",
        "impact": "Users may unknowingly perform sensitive actions like clicking hidden buttons.",
        "remediation": "Implement X-Frame-Options or frame-ancestors directive in CSP.",
        "reference": "https://owasp.org/www-community/attacks/Clickjacking"
    },

    "Missing Security Header": {
        "category": "Security Misconfiguration",
        "cwe": "CWE-693",
        "owasp": "A05:2021 - Security Misconfiguration",
        "description": "One or more important HTTP security headers are not configured.",
        "impact": "Increases exposure to clickjacking, MIME sniffing, downgrade attacks, and information leakage.",
        "remediation": "Configure recommended HTTP security headers such as CSP, HSTS, X-Content-Type-Options.",
        "reference": "https://owasp.org/www-project-secure-headers/"
    },

    "WAF Detected": {
        "category": "Information",
        "cwe": "N/A",
        "owasp": "N/A",
        "description": "A Web Application Firewall (WAF) appears to be protecting the target.",
        "impact": "Security mechanisms may block automated payloads or rate-limit scanning.",
        "remediation": "Adjust scan profile, use stealth mode, or perform manual verification.",
        "reference": "https://owasp.org/www-community/Web_Application_Firewall"
    }
}


# =========================
# Enrichment Engine
# =========================
def enrich_vulnerability(vuln):
    """
    Adds knowledge base intelligence to vulnerability dictionary.
    Does NOT override existing fields like severity or CVSS.
    """

    info = VULN_DB.get(vuln["type"], {})

    vuln["category"] = info.get("category", "Unknown")
    vuln["cwe"] = info.get("cwe", "N/A")
    vuln["owasp"] = info.get("owasp", "N/A")
    vuln["description"] = info.get("description", "")
    vuln["impact"] = info.get("impact", "")
    vuln["remediation"] = info.get("remediation", "")
    vuln["reference"] = info.get("reference", "https://owasp.org")

    return vuln
