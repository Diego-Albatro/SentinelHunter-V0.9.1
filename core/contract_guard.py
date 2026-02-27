REQUIRED_KEYS = {"type", "severity", "parameter", "url"}


def validate_finding_contract(finding):
    if not isinstance(finding, dict):
        raise TypeError("Finding must be dict")

    missing = REQUIRED_KEYS - finding.keys()

    if missing:
        raise ValueError(f"Finding missing keys: {missing}")

    return True
