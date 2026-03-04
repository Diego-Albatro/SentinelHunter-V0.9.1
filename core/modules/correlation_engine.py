# core/correlation_engine.py

def correlate_findings(findings):
    """
    Boost confidence when multiple related findings exist.
    """

    types = [f.type for f in findings]

    for f in findings:

        # SQL multi-vector boost (existing)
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

    # -------------------------------------------------
    # NEW: Advanced SQL multi-vector confidence boost
    # -------------------------------------------------

    if "sql_injection_boolean" in types and "sql_injection_time_based" in types:
        for f in findings:
            if "sql_injection" in f.type:
                f.confidence = 1.0
                f.recalculate_risk()

    return findings