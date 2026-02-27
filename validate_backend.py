"""
SentinelHunter Backend Contract Validator
Validates all locked backend contracts.
"""

from core.fuzzer import run_all_tests
from core.scanner import run_scan
from core.database import (
    initialize_database,
    create_scan,
    insert_vulnerability,
    get_scan_vulnerabilities,
)
from core.scoring import get_base_score, calculate_risk
from core.ai_validator import calculate_confidence


TEST_TARGET = "http://testphp.vulnweb.com"


def validate_fuzzer_contract():
    print("🔎 Validating fuzzer contract...")
    findings = run_all_tests(TEST_TARGET, "Quick")

    assert isinstance(findings, list), "Fuzzer must return list"

    if findings:
        f = findings[0]
        assert isinstance(f, dict), "Finding must be dict"
        required = {"type", "severity", "parameter", "url"}
        assert required.issubset(f.keys()), "Missing required finding keys"

    print("✅ Fuzzer contract OK")


def validate_scanner_contract():
    print("🔎 Validating scanner contract...")
    scan_id, results = run_scan(TEST_TARGET, "Quick")

    assert isinstance(scan_id, str), "scan_id must be string"
    assert isinstance(results, list), "results must be list"

    if results:
        r = results[0]
        required = {"type", "severity", "parameter", "url", "confidence", "risk_score"}
        assert required.issubset(r.keys()), "Scanner result missing keys"

    print("✅ Scanner contract OK")
    return scan_id


def validate_database_contract(scan_id):
    print("🔎 Validating database contract...")
    rows = get_scan_vulnerabilities(scan_id)
    assert isinstance(rows, list), "Database must return list"
    print("✅ Database contract OK")


def validate_scoring_contract():
    print("🔎 Validating scoring contract...")

    # Scoring must accept vulnerability TYPE
    base = get_base_score("SQL Injection")
    assert isinstance(base, (int, float)), "Base score must be numeric"

    risk = calculate_risk(base, 0.9)
    assert isinstance(risk, (int, float)), "Risk must be numeric"

    # AI validator must accept vulnerability dict
    confidence = calculate_confidence({
        "type": "SQL Injection",
        "severity": "Critical",
        "parameter": "id",
        "url": "http://example.com"
    })

    assert isinstance(confidence, float), "Confidence must be float"

    print("✅ Scoring contract OK")


def main():
    print("\n🚀 SentinelHunter Backend Validation Starting\n")

    initialize_database()

    validate_fuzzer_contract()
    scan_id = validate_scanner_contract()
    validate_database_contract(scan_id)
    validate_scoring_contract()

    print("\n🎯 ALL BACKEND CONTRACTS VALIDATED SUCCESSFULLY\n")


if __name__ == "__main__":
    main()
