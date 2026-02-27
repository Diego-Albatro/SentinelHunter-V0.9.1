from core.attacks import (
    test_sql_injection,
    test_xss,
    test_ssrf,
    test_command_injection
)

# ============================================================
# Main Fuzzer Entry
# ============================================================

def run_all_tests(target: str, profile: str = "Quick"):
    findings = []

    # Always run SQL & XSS
    findings.extend(test_sql_injection(target))
    findings.extend(test_xss(target))

    if profile in ["Full", "Aggressive"]:
        findings.extend(test_ssrf(target))
        findings.extend(test_command_injection(target))

    return findings
