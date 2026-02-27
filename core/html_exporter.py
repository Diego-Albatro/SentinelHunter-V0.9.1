from core.database import get_scan_vulnerabilities

def generate_html_report(scan_id):
    vulnerabilities = get_scan_vulnerabilities(scan_id)

    html = """
    <html>
    <head>
        <title>SentinelHunter Report</title>
        <style>
            body { font-family: Arial; }
            table { border-collapse: collapse; width: 100%; }
            th, td { border: 1px solid #ddd; padding: 8px; }
            th { background-color: #333; color: white; }
        </style>
    </head>
    <body>
        <h2>Scan Report</h2>
        <table>
            <tr>
                <th>Type</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Risk Score</th>
                <th>Parameter</th>
                <th>URL</th>
            </tr>
    """

    for vuln in vulnerabilities:
        html += f"""
            <tr>
                <td>{vuln[0]}</td>
                <td>{vuln[1]}</td>
                <td>{vuln[4]}</td>
                <td>{vuln[5]}</td>
                <td>{vuln[2]}</td>
                <td>{vuln[3]}</td>
            </tr>
        """

    html += """
        </table>
    </body>
    </html>
    """

    filename = f"report_{scan_id}.html"

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)

    return filename
