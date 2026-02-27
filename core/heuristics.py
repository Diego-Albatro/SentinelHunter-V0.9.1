# core/heuristics.py

from core.signatures import SQL_ERROR_SIGNATURES, XSS_REFLECTION_MARKERS


def detect_sql_error(response_text):
    if not response_text:
        return False

    response_lower = response_text.lower()

    for signature in SQL_ERROR_SIGNATURES:
        if signature in response_lower:
            return True

    return False


def detect_xss_reflection(response_text):
    if not response_text:
        return False

    for marker in XSS_REFLECTION_MARKERS:
        if marker in response_text:
            return True

    return False
