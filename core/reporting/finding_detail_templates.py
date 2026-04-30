def _missing(value):
    return value is None or value == "" or value == []


def _finding_type(finding):
    return str(finding.get("vuln_type") or finding.get("type") or "").strip().lower()


def _parameter(finding, default="the affected item"):
    return str(finding.get("parameter") or finding.get("location") or default).strip() or default


def _affected_url(finding):
    return str(finding.get("affected_url") or finding.get("url") or "the affected URL").strip() or "the affected URL"


def _fill_missing(finding, details):
    enriched = dict(finding or {})
    for key, value in details.items():
        if _missing(enriched.get(key)):
            enriched[key] = value
    return enriched


def _missing_security_header_details(finding):
    header = _parameter(finding, "security header")
    url = _affected_url(finding)
    return {
        "summary": f"The response is missing the {header} security header.",
        "description": (
            "Security headers help browsers enforce protections such as clickjacking defense, content isolation, "
            "referrer control, and feature restrictions. Missing headers do not usually prove direct exploitation "
            "by themselves, but they reduce browser-side hardening."
        ),
        "impact": (
            "Depending on the missing header, attackers may have more opportunity for clickjacking, MIME sniffing, "
            "referrer leakage, or unwanted browser feature access."
        ),
        "recommendation": (
            f"Set the {header} header with an application-appropriate policy and verify it is returned consistently "
            "on relevant responses."
        ),
        "reproduction_steps": [
            f"Send a GET request to {url}.",
            "Inspect the response headers.",
            f"Confirm the {header} header is absent.",
            "Apply the recommended header server-side.",
            "Re-test and confirm the header is present.",
        ],
        "owasp": "OWASP A05: Security Misconfiguration",
        "cwe": "CWE-693",
    }


def _missing_cookie_flag_details(finding):
    flag = _parameter(finding, "cookie flag").upper()
    url = _affected_url(finding)
    if flag == "HTTPONLY":
        impact = (
            "Without HttpOnly, client-side JavaScript can access the cookie if a script execution issue exists, "
            "increasing session theft risk."
        )
        recommendation = "Set HttpOnly for cookies that do not need to be read by client-side JavaScript."
        cwe = "CWE-1004"
    elif flag == "SECURE":
        impact = (
            "Without Secure, the cookie may be sent over non-HTTPS transport if the application or browser is "
            "directed to an insecure URL."
        )
        recommendation = "Set Secure so the browser only sends the cookie over HTTPS."
        cwe = "CWE-614"
    elif flag == "SAMESITE":
        impact = (
            "Without SameSite, the cookie may be included in more cross-site request contexts, which can increase "
            "CSRF exposure depending on application behavior."
        )
        recommendation = "Set SameSite according to the cookie purpose, commonly Lax or Strict for session cookies."
        cwe = "CWE-1275"
    else:
        impact = (
            "Missing cookie attributes can weaken browser-side session protections and increase exposure in "
            "cross-site or client-side attack scenarios."
        )
        recommendation = "Set Secure, HttpOnly, and SameSite attributes according to cookie purpose."
        cwe = "CWE-693"

    return {
        "summary": f"The response sets a cookie without the {flag} attribute.",
        "description": (
            "Cookie attributes help browsers protect session and application state. Missing attributes do not prove "
            "session compromise by themselves, but they reduce defense-in-depth for cookies returned by the application."
        ),
        "impact": impact,
        "recommendation": (
            f"{recommendation} Set Secure, HttpOnly, and SameSite attributes according to cookie purpose."
        ),
        "reproduction_steps": [
            f"Send a GET request to {url}.",
            "Inspect the Set-Cookie response headers.",
            f"Confirm the cookie is missing the {flag} attribute.",
            "Update the server-side cookie configuration.",
            "Re-test and confirm the expected cookie attributes are present.",
        ],
        "owasp": "OWASP A05: Security Misconfiguration",
        "cwe": cwe,
    }


def _client_config_exposure_details(finding):
    url = _affected_url(finding)
    return {
        "summary": "Client-side configuration data is exposed in the application response.",
        "description": (
            "The client-side application appears to expose configuration values such as service topology, identifiers, "
            "API base URLs, client IDs, or key-like values. Not all client-side configuration is secret, but exposed "
            "values should be reviewed for sensitivity and trust-boundary impact."
        ),
        "impact": (
            "Exposed configuration can help attackers map internal service structure, understand API integrations, "
            "or identify public keys and identifiers that require scope review."
        ),
        "recommendation": (
            "Move true secrets server-side, restrict public keys to the minimum required scope, scope tokens tightly, "
            "and rotate exposed sensitive credentials if they are confirmed sensitive."
        ),
        "reproduction_steps": [
            f"Open or request {url}.",
            "Search the response and linked client assets for configuration objects or key-like values.",
            "Classify each value as public configuration, scoped public key, or sensitive secret.",
            "Remove true secrets from client-side assets and restrict any public keys.",
            "Re-test and confirm sensitive values are no longer exposed client-side.",
        ],
        "owasp": "OWASP A05: Security Misconfiguration",
        "cwe": "CWE-200",
    }


def _api_docs_ui_exposed_details(finding):
    url = _affected_url(finding)
    return {
        "summary": "An API documentation or interactive API UI appears to be publicly accessible.",
        "description": (
            "Public API documentation can expose endpoint structure, request shapes, and testing surfaces. This is not "
            "automatically critical, but it should match the application's intended exposure model."
        ),
        "impact": (
            "If the documentation is intended for internal use only, public exposure may help attackers discover "
            "sensitive endpoints or understand authorization boundaries."
        ),
        "recommendation": (
            "Restrict internal API documentation to authorized users or trusted networks, and ensure public API docs "
            "exclude internal-only operations and sensitive examples."
        ),
        "reproduction_steps": [
            f"Send a GET request to {url}.",
            "Confirm the API documentation UI or schema is accessible.",
            "Determine whether the documentation is intended to be public.",
            "Apply access control if the documentation is internal-only.",
            "Re-test and confirm unauthenticated users cannot access internal documentation.",
        ],
        "owasp": "OWASP A05: Security Misconfiguration",
        "cwe": "CWE-200",
    }


def _business_logic_bug_details(finding):
    url = _affected_url(finding)
    rule = str(
        finding.get("business_logic_rule")
        or finding.get("rule")
        or "the intended business rule"
    ).strip()
    return {
        "summary": f"The application behavior appears to violate {rule}.",
        "description": (
            "Business logic findings describe application behavior that breaks an intended workflow or state rule. "
            "The report should rely on controlled, authorized evidence rather than automated abuse of production state."
        ),
        "impact": (
            "Business rule violations can allow unintended discounts, bypassed workflow steps, state manipulation, "
            "or other abuse depending on the affected workflow."
        ),
        "recommendation": (
            "Enforce the business rule server-side, validate state transitions against trusted server state, add "
            "idempotency or one-time-use checks where appropriate, and log repeated abuse attempts."
        ),
        "reproduction_steps": [
            "Use authorized test accounts or approved staging scope.",
            f"Run the controlled workflow against {url}.",
            "Compare the before and after state fields supplied in the evidence.",
            "Confirm the observed behavior violates the intended rule.",
            "Re-test after remediation to confirm the server enforces the rule.",
        ],
        "owasp": "OWASP A04: Insecure Design",
        "cwe": "CWE-840",
    }


DETAIL_TEMPLATES = {
    "missing_security_header": _missing_security_header_details,
    "missing_cookie_flag": _missing_cookie_flag_details,
    "client_config_exposure": _client_config_exposure_details,
    "api_docs_ui_exposed": _api_docs_ui_exposed_details,
    "business_logic_bug": _business_logic_bug_details,
}


def apply_finding_detail_template(finding):
    if not isinstance(finding, dict):
        return finding

    template = DETAIL_TEMPLATES.get(_finding_type(finding))
    if not template:
        return dict(finding)

    return _fill_missing(finding, template(finding))
