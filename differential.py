def diff_scans(old_scan, new_scan):
    """
    Compare two scan result lists.
    Each entry format:
    (type, severity, param, url, score)
    """

    def signature(v):
        return (v[0], v[2], v[3])  # type, param, url

    old_map = {signature(v): v for v in old_scan}
    new_map = {signature(v): v for v in new_scan}

    old_keys = set(old_map.keys())
    new_keys = set(new_map.keys())

    new_vulns = [new_map[k] for k in new_keys - old_keys]
    fixed_vulns = [old_map[k] for k in old_keys - new_keys]
    unchanged = [new_map[k] for k in new_keys & old_keys]

    return {
        "new": new_vulns,
        "fixed": fixed_vulns,
        "unchanged": unchanged
    }
