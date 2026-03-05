from core.models import Finding
import logging


def validate_finding(finding: Finding) -> Finding:
    """
    Validates Finding objects before they enter the results pipeline.
    This function preserves the original validation logic but ensures
    errors are logged instead of silently breaking scan execution.
    """

    try:

        if not isinstance(finding, Finding):
            raise TypeError("Validator expects Finding object")

        if not finding.vuln_type:
            raise ValueError("Finding missing vuln_type")

        if not finding.severity:
            raise ValueError("Finding missing severity")

        if not finding.url:
            raise ValueError("Finding missing url")

        if finding.confidence < 0 or finding.confidence > 1:
            raise ValueError("Confidence must be between 0 and 1")

        return finding

    except Exception as e:
        logging.debug(f"[Validator] Rejected finding: {e}")
        return None