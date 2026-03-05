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
    
    def get_all(self):
    # return a list of dicts shaped like your stored findings
        cursor = self.conn.cursor()
        cursor.execute("SELECT type, severity, parameter, url, confidence FROM findings ORDER BY rowid DESC")
        rows = cursor.fetchall()
    
        return [
        {"type": r[0], "severity": r[1], "parameter": r[2], "url": r[3], "confidence": r[4]}
        for r in rows
    ]