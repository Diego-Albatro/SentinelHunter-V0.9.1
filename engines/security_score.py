class SecurityScore:

    severity_weights = {
        "Low": 5,
        "Medium": 15,
        "High": 30,
        "Critical": 50
    }

    def calculate(self, findings):
        score = 100
        for f in findings:
            score -= self.severity_weights.get(f["severity"], 0)

        return max(score, 0)