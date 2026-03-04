# core/correlation_engine.py

def correlate_findings(findings):
    """
    Correlation Engine v2

    - Keeps original confidence boosting logic
    - Adds cross-vulnerability chain detection
    - Adds attack surface density logic
    """

    types = [f.type for f in findings]
    urls = [f.url for f in findings]

    # -----------------------------
    # Original Boosting Logic (kept)
    # -----------------------------
    for f in findings:

        # SQL multi-vector boost
        if f.type == "SQL Injection" and types.count("SQL Injection") > 1:
            f.confidence = min(1.0, f.confidence + 0.05)
            f.recalculate_risk()

        # XSS boost
        if f.type == "XSS" and types.count("XSS") > 1:
            f.confidence = min(1.0, f.confidence + 0.05)
            f.recalculate_risk()

        # SSRF boost
        if f.type == "SSRF":
            if "127.0.0.1" in f.url or "localhost" in f.url:
                f.confidence = min(1.0, f.confidence + 0.1)
                f.recalculate_risk()

    # -----------------------------
    # NEW: Cross-Vulnerability Chains
    # -----------------------------

    # SQLi + Sensitive File Exposure
    if any("sql" in t.lower() for t in types) and any("sensitive" in t.lower() for t in types):
        for f in findings:
            if "sql" in f.type.lower():
                f.confidence = min(1.0, f.confidence + 0.1)
                f.recalculate_risk()

    # IDOR + Privilege Boundary
    if any("idor" in t.lower() for t in types) and any("privilege" in t.lower() for t in types):
        for f in findings:
            if "idor" in f.type.lower():
                f.confidence = min(1.0, f.confidence + 0.1)
                f.recalculate_risk()

    # Transport weakness chain
    if any("https" in t.lower() for t in types) and any("hsts" in t.lower() for t in types):
        for f in findings:
            if "https" in f.type.lower() or "hsts" in f.type.lower():
                f.confidence = min(1.0, f.confidence + 0.05)
                f.recalculate_risk()

    # -----------------------------
    # NEW: Attack Surface Density
    # -----------------------------
    url_counts = {}
    for f in findings:
        url_counts.setdefault(f.url, []).append(f)

    for url, flist in url_counts.items():
        high_count = sum(1 for x in flist if x.severity.lower() in ("high", "critical"))

        if high_count >= 3:
            for x in flist:
                x.confidence = min(1.0, x.confidence + 0.05)
                x.recalculate_risk()

    return findings