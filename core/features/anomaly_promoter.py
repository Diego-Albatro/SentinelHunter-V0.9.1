def promote_auth_anomalies(records):
    findings = []

    for record in records:
        record = dict(record or {})
        status_a = record.get("status_a")
        status_b = record.get("status_b")
        delta = record.get("delta", 0)
        similarity = record.get("similarity", 1)
        endpoint = record.get("endpoint")

        is_status_mismatch = status_a != status_b
        is_extreme_delta = delta >= 0.9
        is_low_similarity = similarity <= 0.1

        if is_status_mismatch or is_extreme_delta or is_low_similarity:
            findings.append({
                "type": "auth_state_anomaly",
                "severity": "HIGH",
                "confidence": 0.95,
                "endpoint": endpoint,
                "status_a": status_a,
                "status_b": status_b,
                "delta": delta,
                "similarity": similarity,
            })

    return findings
