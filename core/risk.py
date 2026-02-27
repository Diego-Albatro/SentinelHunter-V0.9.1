def calculate_risk_score(findings):
    if not findings:
        return 0, {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    total_score = 0
    breakdown = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    for finding in findings:
        severity = finding.severity
        breakdown[severity] += 1
        total_score += finding.risk_score

    average_score = total_score / len(findings)
    risk_score = round((average_score / 10) * 100)

    return risk_score, breakdown