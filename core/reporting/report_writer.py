# core/reporting/report_writer.py

import os
import json
import html
from datetime import datetime


def _finding_to_dict(f):
    """
    Normalizes either:
    - dict findings
    - Finding model instances
    into a single JSON-safe dict shape.
    """
    if f is None:
        return {}

    if isinstance(f, dict):
        # Normalize keys (some modules use "type", some use "vuln_type")
        vuln_type = f.get("vuln_type") or f.get("type") or "unknown"
        severity = f.get("severity") or "unknown"
        url = f.get("url") or ""
        parameter = f.get("parameter") or ""
        confidence = f.get("confidence")
        risk_score = f.get("risk_score")
        evidence = f.get("evidence") or {}
        return {
            "vuln_type": vuln_type,
            "severity": severity,
            "url": url,
            "parameter": parameter,
            "confidence": confidence,
            "risk_score": risk_score,
            "evidence": evidence,
        }

    # Object-style Finding (or compatible)
    vuln_type = getattr(f, "vuln_type", None) or getattr(f, "type", None) or "unknown"
    severity = getattr(f, "severity", "unknown") or "unknown"
    url = getattr(f, "url", "") or ""
    parameter = getattr(f, "parameter", "") or ""
    confidence = getattr(f, "confidence", None)
    risk_score = getattr(f, "risk_score", None)
    evidence = getattr(f, "evidence", None) or {}

    # If evidence is not dict, stringify it safely
    if not isinstance(evidence, dict):
        evidence = {"raw": str(evidence)}

    return {
        "vuln_type": vuln_type,
        "severity": severity,
        "url": url,
        "parameter": parameter,
        "confidence": confidence,
        "risk_score": risk_score,
        "evidence": evidence,
    }


def normalize_findings(findings):
    if not findings:
        return []
    out = []
    for f in findings:
        out.append(_finding_to_dict(f))
    return out


def build_summary(findings_dicts):
    """
    Summary counts by severity + type.
    """
    by_sev = {}
    by_type = {}

    for f in findings_dicts:
        sev = (f.get("severity") or "unknown").lower()
        typ = (f.get("vuln_type") or "unknown").lower()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        by_type[typ] = by_type.get(typ, 0) + 1

    return {
        "total": len(findings_dicts),
        "by_severity": dict(sorted(by_sev.items(), key=lambda x: (-x[1], x[0]))),
        "by_type": dict(sorted(by_type.items(), key=lambda x: (-x[1], x[0]))),
    }


def write_json_report(out_dir, scan_id, target, mode, findings):
    os.makedirs(out_dir, exist_ok=True)

    findings_dicts = normalize_findings(findings)
    summary = build_summary(findings_dicts)

    payload = {
        "scan_id": scan_id,
        "target": target,
        "mode": mode,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "summary": summary,
        "findings": findings_dicts,
    }

    path = os.path.join(out_dir, f"report_{scan_id}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return path


def write_html_report(out_dir, scan_id, target, mode, findings):
    os.makedirs(out_dir, exist_ok=True)

    findings_dicts = normalize_findings(findings)
    summary = build_summary(findings_dicts)

    def esc(x):
        return html.escape("" if x is None else str(x))

    # Simple professional HTML (no external assets)
    rows = []
    for f in findings_dicts:
        rows.append(
            "<tr>"
            f"<td>{esc(f.get('severity'))}</td>"
            f"<td>{esc(f.get('vuln_type'))}</td>"
            f"<td style='word-break:break-all'>{esc(f.get('url'))}</td>"
            f"<td>{esc(f.get('parameter'))}</td>"
            f"<td>{esc(f.get('risk_score'))}</td>"
            f"<td>{esc(f.get('confidence'))}</td>"
            f"</tr>"
        )

    sev_lines = "".join(
        f"<li><b>{esc(k)}</b>: {esc(v)}</li>" for k, v in (summary.get("by_severity") or {}).items()
    )

    type_lines = "".join(
        f"<li><b>{esc(k)}</b>: {esc(v)}</li>" for k, v in (summary.get("by_type") or {}).items()
    )

    html_doc = f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>SentinelHunter Report {esc(scan_id)}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; }}
    .meta {{ margin-bottom: 12px; }}
    .box {{ border: 1px solid #ddd; padding: 12px; border-radius: 8px; margin-bottom: 12px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border: 1px solid #ddd; padding: 8px; font-size: 13px; vertical-align: top; }}
    th {{ background: #f5f5f5; text-align: left; }}
    .muted {{ color: #666; font-size: 12px; }}
  </style>
</head>
<body>
  <h2>SentinelHunter Report</h2>

  <div class="meta muted">
    <div><b>Scan ID:</b> {esc(scan_id)}</div>
    <div><b>Target:</b> {esc(target)}</div>
    <div><b>Mode:</b> {esc(mode)}</div>
    <div><b>Generated:</b> {esc(datetime.utcnow().isoformat() + "Z")}</div>
  </div>

  <div class="box">
    <h3>Summary</h3>
    <p><b>Total findings:</b> {esc(summary.get("total"))}</p>
    <div style="display:flex; gap:40px; flex-wrap:wrap;">
      <div>
        <h4>By severity</h4>
        <ul>{sev_lines}</ul>
      </div>
      <div>
        <h4>By type</h4>
        <ul>{type_lines}</ul>
      </div>
    </div>
  </div>

  <div class="box">
    <h3>Findings</h3>
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Type</th>
          <th>URL</th>
          <th>Parameter</th>
          <th>Risk</th>
          <th>Confidence</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows) if rows else '<tr><td colspan="6">No findings</td></tr>'}
      </tbody>
    </table>
  </div>

  <p class="muted">
    Authorized testing only. The author is not responsible for misuse.
  </p>
</body>
</html>
"""

    path = os.path.join(out_dir, f"report_{scan_id}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)

    return path