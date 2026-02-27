from core.database import VulnerabilityDatabase


class ResultStore:

    def __init__(self):
        self.db = VulnerabilityDatabase()

    def store(self, findings):
        for finding in findings:
            self.db.insert_finding(finding)

    def fetch_all(self):
        return self.db.get_all()

    def close(self):
        self.db.close()