REQUEST_TIMEOUT = 5

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security"
]


def analyze_headers(session, url):
    findings = []

    try:
        r = session.get(url, timeout=REQUEST_TIMEOUT, verify=False)
        headers = r.headers

        for header in SECURITY_HEADERS:
            if header not in headers:
                findings.append((
                    "Missing Security Header",
                    "Medium",
                    header,
                    url
                ))

    except Exception:
        pass

    return findings
