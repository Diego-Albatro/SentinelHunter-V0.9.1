def generate_html_report(scan_id, vulnerabilities):
    html = f"""
    <html>
    <head>
        <title>SentinelHunter Report</title>
        <style>
            body {{ font-family: Arial; background:#111; color:#eee; }}
            table {{ width:100%; border-collapse: collapse; }}
            th, td {{ padding:8px; border:1px solid #333; }}
            th {{ background:#222; }}
        </style>
    </head>
    <body>
    <h2>Scan ID: {scan_id}</h2>
    <table>
    <tr>
        <th>Type</th>
        <th>Severity</th>
        <th>Base CVSS</th>
        <th>Adjusted CVSS</th>
        <th>Confidence</th>
        <th>URL</th>
    </tr>
    """

    for v in vulnerabilities:
        html += f"""
        <tr>
            <td>{v['type']}</td>
            <td>{v['severity']}</td>
            <td>{v['cvss']}</td>
            <td>{v['adjusted_cvss']}</td>
            <td>{round(v['confidence']*100,1)}%</td>
            <td>{v['url']}</td>
        </tr>
        """

    html += "</table></body></html>"

    with open(f"report_{scan_id}.html", "w", encoding="utf-8") as f:
        f.write(html)
