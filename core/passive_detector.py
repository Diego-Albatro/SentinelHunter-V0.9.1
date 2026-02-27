def analyze_passive(request_bytes, response_bytes):
    findings = []

    try:
        request_text = request_bytes.decode(errors="ignore")
        response_text = response_bytes.decode(errors="ignore")

        # ------------------------
        # Missing Security Headers
        # ------------------------
        security_headers = [
            "Content-Security-Policy",
            "X-Frame-Options",
            "Strict-Transport-Security",
            "X-Content-Type-Options"
        ]

        for header in security_headers:
            if header not in response_text:
                findings.append((
                    "Missing Security Header (Passive)",
                    "Medium",
                    header,
                    "Response Header"
                ))

        # ------------------------
        # Server Version Disclosure
        # ------------------------
        if "Server:" in response_text:
            findings.append((
                "Server Version Disclosure",
                "Low",
                "Server Header",
                "Response Header"
            ))

        # ------------------------
        # Insecure Cookies
        # ------------------------
        if "Set-Cookie:" in response_text:
            if "Secure" not in response_text:
                findings.append((
                    "Cookie Without Secure Flag",
                    "Medium",
                    "Set-Cookie",
                    "Response Header"
                ))

            if "HttpOnly" not in response_text:
                findings.append((
                    "Cookie Without HttpOnly",
                    "Medium",
                    "Set-Cookie",
                    "Response Header"
                ))

        # ------------------------
        # Suspicious Parameters
        # ------------------------
        suspicious = ["id=", "file=", "path=", "redirect="]
        for s in suspicious:
            if s in request_text:
                findings.append((
                    "Potentially Sensitive Parameter",
                    "Low",
                    s,
                    "Request URL"
                ))

    except:
        pass

    return findings
