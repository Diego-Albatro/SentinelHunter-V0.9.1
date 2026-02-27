from datetime import datetime
from core.diff_engine import compare_scans
from core.database import get_scan_vulnerabilities


def generate_diff_report(old_scan_id, new_scan_id, output_file="diff_report.html"):
    diff = compare_scans(old_scan_id, new_scan_id)

    new = diff["new"]
    resolved = diff["resolved"]
    unchanged = diff["unchanged"]

    old_vulns = get_scan_vulnerabilities(old_scan_id)
    new_vulns = get_scan_vulnerabilities(new_scan_id)

    html = f"""
    <html>
    <head>
        <title>SentinelHunter Differential Report</title>
        <style>
            body {{
                font-family: Arial;
                background-color: #111;
                color: #eee;
                padding: 30px;
            }}
            h1 {{
                color: #00ffcc;
            }}
            .section {{
                margin-bottom: 40px;
                padding: 20px;
                border-radius: 8px;
            }}
            .new {{
                background-color: #2b0000;
                border-left: 6px solid red;
            }}
            .resolved {{
                background-color: #002b00;
                border-left: 6px solid lime;
            }}
            .unchanged {{
                background-color: #1a1a1a;
                border-left: 6px solid gray;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 15px;
            }}
            th, td {{
                border: 1px solid #333;
                padding: 8px;
                text-align: left;
            }}
            th {{
                background-color: #222;
            }}
            .critical {{ color: red; }}
            .high {{ color: orange; }}
            .medium {{ color: yellow; }}
            .low {{ color: lightgreen; }}
        </style>
    </head>
    <body>

    <h1>SentinelHunter Differential Security Report</h1>
    <p><b>Generated:</b> {datetime.utcnow()}</p>
    <p><b>Old Scan ID:</b> {old_scan_id}</p>
    <p><b>New Scan ID:</b> {new_scan_id}</p>

    <h2>Executive Summary</h2>
    <ul>
        <li>Total Old Findings: {len(old_vulns)}</li>
        <li>Total New Findings: {len(new_vulns)}</li>
        <li>New Vulnerabilities: {len(new)}</li>
        <li>Resolved Vulnerabilities: {len(resolved)}</li>
        <li>Unchanged Vulnerabilities: {len(unchanged)}</li>
    </ul>
    """

    def build_table(items):
        if not items:
            return "<p>No findings.</p>"

        rows = ""
        for v in items:
            severity_class = v["severity"].lower()
            rows += f"""
                <tr>
                    <td>{v['type']}</td>
                    <td class="{severity_class}">{v['severity']}</td>
                    <td>{v['parameter']}</td>
                    <td>{v['url']}</td>
                    <td>{round(v['confidence'], 2)}</td>
                    <td>{round(v['risk_score'], 2)}</td>
                </tr>
            """

        return f"""
        <table>
            <tr>
                <th>Type</th>
                <th>Severity</th>
                <th>Parameter</th>
                <th>URL</th>
                <th>Confidence</th>
                <th>Risk Score</th>
            </tr>
            {rows}
        </table>
        """

    html += f"""
    <div class="section new">
        <h2>New Vulnerabilities</h2>
        {build_table(new)}
    </div>

    <div class="section resolved">
        <h2>Resolved Vulnerabilities</h2>
        {build_table(resolved)}
    </div>

    <div class="section unchanged">
        <h2>Unchanged Vulnerabilities</h2>
        {build_table(unchanged)}
    </div>

    </body>
    </html>
    """

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html)

    return output_file
