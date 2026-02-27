from request_manager import safe_request

WAF_SIGNATURES = [
    "cloudflare",
    "sucuri",
    "akamai",
    "imperva",
    "mod_security"
]


def detect_waf(session, url):
    findings = []

    response = safe_request(session, "GET", url)
    if not response:
        return findings

    server_header = response.headers.get("Server", "").lower()
    body = response.text.lower()

    for waf in WAF_SIGNATURES:
        if waf in server_header or waf in body:
            findings.append((
                "WAF Detected",
                "Info",
                waf,
                url
            ))
            break

    return findings
