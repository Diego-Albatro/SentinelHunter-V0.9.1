from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


class CSPAnalysisModule:
    """
    CSP quality analyzer (not just presence):
    - missing CSP
    - unsafe-inline / unsafe-eval
    - wildcard sources
    - missing script-src (falls back to default-src)
    - overly permissive default-src
    """

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def _get_header(self, headers: dict, name: str):
        for k, v in (headers or {}).items():
            if str(k).lower() == name.lower():
                return v
        return None

    def _parse_csp(self, csp_value: str):
        # returns dict: directive -> list[tokens]
        directives = {}
        if not csp_value:
            return directives

        parts = [p.strip() for p in str(csp_value).split(";") if p.strip()]
        for part in parts:
            toks = [t.strip() for t in part.split() if t.strip()]
            if not toks:
                continue
            directive = toks[0].lower()
            sources = [t.lower() for t in toks[1:]]
            directives[directive] = sources
        return directives

    def detect(self, target):
        findings = []

        resp = self.request_engine.get(target)
        if not resp:
            return findings

        headers = resp.get("headers", {}) or {}

        csp = self._get_header(headers, "Content-Security-Policy")
        csp_ro = self._get_header(headers, "Content-Security-Policy-Report-Only")

        # Prefer enforced CSP; if only report-only exists, still analyze but lower severity
        active_csp = csp if csp else csp_ro
        report_only = (csp is None and csp_ro is not None)

        if not active_csp:
            base = get_base_score("medium")
            conf = 0.95
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="csp_missing",
                severity="medium",
                parameter="Content-Security-Policy",
                url=target,
                confidence=conf,
                risk_score=risk
            )))
            return findings

        directives = self._parse_csp(active_csp)

        # Determine where scripts are controlled
        script_src = directives.get("script-src")
        default_src = directives.get("default-src")

        # If script-src missing, scripts inherit default-src (we flag as weak practice)
        if script_src is None:
            base = get_base_score("low")
            conf = 0.85
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="csp_missing_script_src",
                severity="low",
                parameter="script-src",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        # Pick the effective script policy for analysis
        effective_script = script_src if script_src is not None else (default_src or [])

        # Helpers
        def has(token_list, token):
            return token in (token_list or [])

        def has_wildcard(token_list):
            tl = token_list or []
            return "*" in tl or any(t.startswith("*.") for t in tl)

        def has_data_scheme(token_list):
            return any(t.startswith("data:") for t in (token_list or []))

        # 1) unsafe-inline
        if has(effective_script, "'unsafe-inline'"):
            base = get_base_score("high")
            conf = 0.9 if not report_only else 0.8
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="csp_unsafe_inline",
                severity="high" if not report_only else "medium",
                parameter="script-src 'unsafe-inline'",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        # 2) unsafe-eval
        if has(effective_script, "'unsafe-eval'"):
            base = get_base_score("high")
            conf = 0.9 if not report_only else 0.8
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="csp_unsafe_eval",
                severity="high" if not report_only else "medium",
                parameter="script-src 'unsafe-eval'",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        # 3) Wildcards in script-src
        if has_wildcard(effective_script):
            base = get_base_score("medium")
            conf = 0.85 if not report_only else 0.75
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="csp_script_src_wildcard",
                severity="medium",
                parameter="script-src wildcard",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        # 4) data: in script-src (often unsafe)
        if has_data_scheme(effective_script):
            base = get_base_score("medium")
            conf = 0.85 if not report_only else 0.75
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="csp_script_src_allows_data",
                severity="medium",
                parameter="script-src data:",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        # 5) Overly permissive default-src
        if default_src:
            if "*" in default_src:
                base = get_base_score("medium")
                conf = 0.85 if not report_only else 0.75
                risk = calculate_risk(base, conf)
                findings.append(validate_finding(Finding(
                    vuln_type="csp_default_src_wildcard",
                    severity="medium",
                    parameter="default-src *",
                    url=target,
                    confidence=conf,
                    risk_score=risk
                )))
            if "'unsafe-inline'" in default_src or "'unsafe-eval'" in default_src:
                base = get_base_score("medium")
                conf = 0.85 if not report_only else 0.75
                risk = calculate_risk(base, conf)
                findings.append(validate_finding(Finding(
                    vuln_type="csp_default_src_unsafe",
                    severity="medium",
                    parameter="default-src unsafe-*",
                    url=target,
                    confidence=conf,
                    risk_score=risk
                )))

        # 6) Report-Only note (informational)
        if report_only:
            base = get_base_score("low")
            conf = 0.9
            risk = calculate_risk(base, conf)
            findings.append(validate_finding(Finding(
                vuln_type="csp_report_only",
                severity="low",
                parameter="Content-Security-Policy-Report-Only",
                url=target,
                confidence=conf,
                risk_score=risk
            )))

        return findings