# core/passive_engine.py

def analyze_response(url, response_text):
    """
    Passive detection engine.
    Analyzes response body for common misconfigurations.
    Returns a list of findings.
    """

    findings = []

    # Example: Information disclosure
    if "phpinfo()" in response_text.lower():
        findings.append({
            "type": "Information Disclosure",
            "severity": "Medium",
            "parameter": "",
            "url": url,
            "confidence": 0.7,
            "risk_score": 5.0
        })

    # Example: Debug leak
    if "stack trace" in response_text.lower():
        findings.append({
            "type": "Debug Information Leak",
            "severity": "Low",
            "parameter": "",
            "url": url,
            "confidence": 0.6,
            "risk_score": 4.0
        })

    return findings
