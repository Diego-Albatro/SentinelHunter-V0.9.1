import sqlite3


class VulnerabilityDatabase:
    def __init__(self, db_name="sentinelhunter.db"):
        self.conn = sqlite3.connect(db_name)
        self.create_table()

    def create_table(self):
        cursor = self.conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            vuln_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            parameter TEXT NOT NULL,
            url TEXT NOT NULL,
            confidence REAL NOT NULL,
            risk_score REAL NOT NULL,
            fingerprint TEXT NOT NULL UNIQUE
        )
        """)
        self.conn.commit()

    def insert_finding(self, finding):
        cursor = self.conn.cursor()
        try:
            cursor.execute("""
            INSERT INTO findings (
                id, vuln_type, severity,
                parameter, url,
                confidence, risk_score,
                fingerprint
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding.id,
                finding.vuln_type,
                finding.severity,
                finding.parameter,
                finding.url,
                finding.confidence,
                finding.risk_score,
                finding.fingerprint
            ))
            self.conn.commit()
        except sqlite3.IntegrityError:
            pass  # Duplicate fingerprint ignored

    def get_all(self):
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM findings")
        return cursor.fetchall()

    def close(self):
        self.conn.close()