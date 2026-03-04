# core/modules/sql_injection.py

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.models import Finding
from core.validator import validate_finding
from core.scoring import get_base_score, calculate_risk


TIME_DELAY_SECONDS = 5
TIME_THRESHOLD = 4.5


class SQLInjectionModule:

    def __init__(self, request_engine):
        self.engine = request_engine

    # -------------------------------------------------
    # Helpers
    # -------------------------------------------------

    def _set_param(self, url, param, value):
        parsed = urlparse(url)
        q = parse_qs(parsed.query)

        if param not in q:
            return None

        q[param] = [str(value)]
        new_query = urlencode(q, doseq=True)

        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            parsed.fragment
        ))

    def _is_time_delay(self, baseline_elapsed, test_elapsed):
        if baseline_elapsed is None or test_elapsed is None:
            return False
        return (test_elapsed - baseline_elapsed) >= TIME_THRESHOLD

    def _detect_sql_errors(self, body):
        if not body:
            return None

        errors = {
            "mysql": [
                "You have an error in your SQL syntax",
                "mysql_fetch",
                "MySQL server version"
            ],
            "postgres": [
                "PG::SyntaxError",
                "PostgreSQL",
                "pg_query"
            ],
            "mssql": [
                "Microsoft OLE DB Provider",
                "Unclosed quotation mark",
                "SQL Server"
            ],
            "oracle": [
                "ORA-00933",
                "ORA-01756",
                "Oracle error"
            ]
        }

        body_lower = body.lower()

        for db, patterns in errors.items():
            for p in patterns:
                if p.lower() in body_lower:
                    return db

        return None

    # -------------------------------------------------
    # Detection
    # -------------------------------------------------

    def detect(self, url):
        findings = []

        parsed = urlparse(url)
        q = parse_qs(parsed.query)

        if not q:
            return findings

        baseline_resp = self.engine.get(url)
        baseline_body = baseline_resp.get("body", "")
        baseline_elapsed = baseline_resp.get("elapsed")

        for param, values in q.items():
            if not values:
                continue

            original_value = values[0]

            # -------------------------------------------------
            # BOOLEAN-BASED SQLi (existing logic untouched)
            # -------------------------------------------------

            true_payload = f"{original_value} AND 1=1"
            false_payload = f"{original_value} AND 1=2"

            true_url = self._set_param(url, param, true_payload)
            false_url = self._set_param(url, param, false_payload)

            if true_url and false_url:
                true_resp = self.engine.get(true_url)
                false_resp = self.engine.get(false_url)

                if true_resp and false_resp:
                    if true_resp.get("body") != false_resp.get("body"):
                        base = get_base_score("critical")
                        confidence = 1.0
                        risk = calculate_risk(base, confidence)

                        findings.append(validate_finding(Finding(
                            vuln_type="sql_injection_boolean",
                            severity="critical",
                            parameter=param,
                            url=true_url,
                            confidence=confidence,
                            risk_score=risk
                        )))

            # -------------------------------------------------
            # TIME-BASED SQLi (NEW - additive)
            # -------------------------------------------------

            time_payload = f"{original_value} AND SLEEP({TIME_DELAY_SECONDS})"
            time_url = self._set_param(url, param, time_payload)

            if time_url:
                time_resp = self.engine.get(time_url)

                time_elapsed = time_resp.get("elapsed")

                if self._is_time_delay(baseline_elapsed, time_elapsed):
                    base = get_base_score("critical")
                    confidence = 0.95
                    risk = calculate_risk(base, confidence)

                    findings.append(validate_finding(Finding(
                        vuln_type="sql_injection_time_based",
                        severity="critical",
                        parameter=param,
                        url=time_url,
                        confidence=confidence,
                        risk_score=risk
                    )))

            # -------------------------------------------------
            # ERROR-BASED SQLi (NEW - additive)
            # -------------------------------------------------

            error_payload = f"{original_value}'"
            error_url = self._set_param(url, param, error_payload)

            if error_url:
                error_resp = self.engine.get(error_url)
                db_type = self._detect_sql_errors(error_resp.get("body"))

                if db_type:
                    base = get_base_score("critical")
                    confidence = 0.9
                    risk = calculate_risk(base, confidence)

                    findings.append(validate_finding(Finding(
                        vuln_type=f"sql_injection_error_based_{db_type}",
                        severity="critical",
                        parameter=param,
                        url=error_url,
                        confidence=confidence,
                        risk_score=risk
                    )))

        return findings