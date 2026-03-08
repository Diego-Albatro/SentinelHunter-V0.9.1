import sqlite3


class VulnerabilityDatabase:
    def __init__(self, db_name="sentinelhunter.db"):
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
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

    def get_scan_vulnerabilities(self, scan_id):
        """
        If your schema later includes scan_id,
        update this query accordingly.
        For now, return all findings.
        """
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM findings")
        return cursor.fetchall()

    def close(self):
        self.conn.close()


# =========================================================
# TOP-LEVEL COMPATIBILITY FUNCTIONS (Required by GUI/diff)
# =========================================================

def get_all_scans():
    db = VulnerabilityDatabase()
    results = db.get_all()
    db.close()
    return results


def get_scan_vulnerabilities(scan_id):
    db = VulnerabilityDatabase()
    results = db.get_scan_vulnerabilities(scan_id)
    db.close()
    return results