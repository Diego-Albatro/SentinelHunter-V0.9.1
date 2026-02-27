import re


UUID_PATTERN = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE
)

LONG_NUMBER_PATTERN = re.compile(r"\b\d{6,}\b")


def normalize_body(body: str) -> str:
    """
    Remove unstable dynamic content before comparison.
    """

    if not body:
        return ""

    body = UUID_PATTERN.sub("", body)
    body = LONG_NUMBER_PATTERN.sub("", body)

    return body