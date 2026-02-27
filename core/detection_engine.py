# core/detection_engine.py

from core.heuristics import detect_sql_error, detect_xss_reflection


def analyze_response(response_text, payload, param, url):
    findings = []

    if not response_text:
        return findings

    if detect_sql_error(response_text):
        findings.append({
            "type": "SQL Injection",
            "severity": "Critical",
            "parameter": param,
            "url": url
        })

    if detect_xss_reflection(response_text):
        findings.append({
            "type": "XSS",
            "severity": "High",
            "parameter": param,
            "url": url
        })

    return findings


def analyze_time_delay(response_time, payload, param, url):
    findings = []

    if response_time and response_time > 4:
        findings.append({
            "type": "Blind SQL Injection (Time-Based)",
            "severity": "Critical",
            "parameter": param,
            "url": url
        })

    return findings
