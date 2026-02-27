from scanner import Scanner
from database import VulnerabilityDatabase


def main():
    print("[*] Starting core validation...")

    scanner = Scanner()
    db = VulnerabilityDatabase()

    target = "http://example.com"
    print(f"[*] Scanning {target}")

    vuln = scanner.scan(target)

    print("[*] Inserting vulnerability into database...")
    db.insert_vulnerability(vuln)

    print("[*] Fetching stored records...")
    results = db.get_all()

    print("\n=== STORED VULNERABILITIES ===")
    for r in results:
        print(r)

    db.close()
    print("\n✅ Core validation successful.")


if __name__ == "__main__":
    main()