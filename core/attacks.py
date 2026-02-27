import requests
import random
import string
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from core.xss_refinement import refine_xss_confidence
REQUEST_TIMEOUT = 10


# ============================================================
# Utility
# ============================================================

def extract_parameters(url: str):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    return list(params.keys())


def build_injected_url(target: str, param_name: str, new_value: str):
    parsed = urlparse(target)
    params = parse_qs(parsed.query)
    params[param_name] = [new_value]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def safe_request(url: str):
    try:
        return requests.get(url, timeout=REQUEST_TIMEOUT, verify=False)
    except Exception:
        return None


# ============================================================
# SQL Injection
# ============================================================

def test_sql_injection(target: str):
    findings = []

    parameters = extract_parameters(target)
    if not parameters:
        return findings

    baseline = safe_request(target)
    if not baseline:
        return findings

    baseline_text = baseline.text.lower()

    for param in parameters:

        # --- Error-based SQL ---
        payload = "'"
        injected_url = build_injected_url(target, param, payload)
        response = safe_request(injected_url)

        if response:
            error_signatures = [
                "sql syntax",
                "mysql",
                "syntax error",
                "warning",
                "unclosed quotation"
            ]

            if any(sig in response.text.lower() for sig in error_signatures):
                findings.append({
                    "type": "sql_injection_error",
                    "severity": "Critical",
                    "parameter": param,
                    "url": injected_url
                })

        # --- Boolean-based SQL ---
        true_payload = "1 AND 1=1"
        false_payload = "1 AND 1=2"

        true_url = build_injected_url(target, param, true_payload)
        false_url = build_injected_url(target, param, false_payload)

        r_true = safe_request(true_url)
        r_false = safe_request(false_url)

        if r_true and r_false:
            if r_true.text != r_false.text:
                findings.append({
                    "type": "sql_injection_boolean",
                    "severity": "Critical",
                    "parameter": param,
                    "url": true_url
                })

    return findings


# ============================================================
# XSS
# ============================================================

def test_xss(target: str):
    findings = []

    parameters = extract_parameters(target)
    if not parameters:
        return findings

    for param in parameters:
        token = "XSS" + ''.join(random.choices(string.digits, k=6))
        payload = f'"><{token}>'

        injected_url = build_injected_url(target, param, payload)
        response = safe_request(injected_url)

        if response and token in response.text:

            confidence = refine_xss_confidence(response.text, payload)

            # Ignore safely encoded reflections
            if confidence is None:
                continue

            findings.append({
                "type": "xss_reflected",
                "severity": "High",
                "parameter": param,
                "url": injected_url,
                "confidence": confidence
            })

    return findings


# ============================================================
# SSRF
# ============================================================

def test_ssrf(target: str):
    findings = []

    parsed = urlparse(target)
    params = parse_qs(parsed.query)
    if not params:
        return findings

    vulnerable_params = ["url", "redirect", "next", "callback"]

    for param in params:
        if param.lower() not in vulnerable_params:
            continue

        injected_url = build_injected_url(target, param, "http://127.0.0.1")
        response = safe_request(injected_url)

        if response:
            findings.append({
                "type": "ssrf",
                "severity": "Medium",
                "parameter": param,
                "url": injected_url
            })

    return findings


# ============================================================
# Command Injection
# ============================================================

def test_command_injection(target: str):
    findings = []

    parameters = extract_parameters(target)
    if not parameters:
        return findings

    for param in parameters:
        payload = ";id"
        injected_url = build_injected_url(target, param, payload)
        response = safe_request(injected_url)

        if response and ("uid=" in response.text or "gid=" in response.text):
            findings.append({
                "type": "command_injection",
                "severity": "Critical",
                "parameter": param,
                "url": injected_url
            })

    return findings