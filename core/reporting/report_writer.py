# core/reporting/report_writer.py

import os
import json
import html
from datetime import datetime


SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
    "unknown": 5,
}


def _severity_sort_key(severity):
    sev = str(severity or "unknown").lower()
    return (SEVERITY_ORDER.get(sev, 99), sev)


def _format_display_value(value):
    if value in (None, ""):
        return ""

    if isinstance(value, str):
        return value

    return json.dumps(value, indent=2, ensure_ascii=False)


def _finding_location(finding_dict):
    return finding_dict.get("parameter") or ""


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
        vuln_type = f.get("vuln_type") or f.get("type") or "unknown"
        severity = f.get("severity") or "unknown"
        url = f.get("url") or ""
        parameter = f.get("parameter") or ""
        confidence = f.get("confidence")
        risk_score = f.get("risk_score")
        payload = f.get("payload")
        evidence = f.get("evidence") or {}

        finding_dict = {
            "vuln_type": vuln_type,
            "severity": severity,
            "url": url,
            "affected_url": url,
            "parameter": parameter,
            "confidence": confidence,
            "risk_score": risk_score,
            "payload": payload,
            "evidence": evidence,
        }
        finding_dict["location"] = _finding_location(finding_dict)
        finding_dict["evidence_text"] = _format_display_value(evidence)
        return finding_dict

    vuln_type = getattr(f, "vuln_type", None) or getattr(f, "type", None) or "unknown"
    severity = getattr(f, "severity", "unknown") or "unknown"
    url = getattr(f, "url", "") or ""
    parameter = getattr(f, "parameter", "") or ""
    confidence = getattr(f, "confidence", None)
    risk_score = getattr(f, "risk_score", None)
    payload = getattr(f, "payload", None)
    evidence = getattr(f, "evidence", None) or {}

    if not isinstance(evidence, dict):
        evidence = {"raw": str(evidence)}

    finding_dict = {
        "vuln_type": vuln_type,
        "severity": severity,
        "url": url,
        "affected_url": url,
        "parameter": parameter,
        "confidence": confidence,
        "risk_score": risk_score,
        "payload": payload,
        "evidence": evidence,
    }
    finding_dict["location"] = _finding_location(finding_dict)
    finding_dict["evidence_text"] = _format_display_value(evidence)
    return finding_dict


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


def build_group_indexes(findings_dicts):
    by_severity = {}
    by_type = {}

    for f in findings_dicts:
        finding_index = f.get("index")
        sev = (f.get("severity") or "unknown").lower()
        typ = (f.get("vuln_type") or "unknown").lower()

        by_severity.setdefault(sev, []).append(finding_index)
        by_type.setdefault(typ, []).append(finding_index)

    return {
        "by_severity": dict(sorted(by_severity.items(), key=lambda item: _severity_sort_key(item[0]))),
        "by_type": dict(sorted(by_type.items(), key=lambda item: item[0])),
    }


def _group_findings_by_severity(findings_dicts):
    grouped = {}
    for finding in findings_dicts:
        sev = (finding.get("severity") or "unknown").lower()
        grouped.setdefault(sev, []).append(finding)

    return [
        (severity, grouped[severity])
        for severity in sorted(grouped.keys(), key=_severity_sort_key)
    ]


def write_json_report(out_dir, scan_id, target, mode, findings):

    os.makedirs(out_dir, exist_ok=True)

    findings_dicts = normalize_findings(findings)
    for index, finding in enumerate(findings_dicts, start=1):
        finding["index"] = index
    summary = build_summary(findings_dicts)
    finding_groups = build_group_indexes(findings_dicts)

    payload = {
        "scan_id": scan_id,
        "target": target,
        "mode": mode,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "summary": summary,
        "finding_groups": finding_groups,
        "findings": findings_dicts,
    }

    path = os.path.join(out_dir, f"report_{scan_id}.json")

    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return path


def write_html_report(out_dir, scan_id, target, mode, findings):

    os.makedirs(out_dir, exist_ok=True)

    findings_dicts = normalize_findings(findings)
    for index, finding in enumerate(findings_dicts, start=1):
        finding["index"] = index
    summary = build_summary(findings_dicts)
    grouped_findings = _group_findings_by_severity(findings_dicts)
    generated_at = datetime.utcnow().isoformat() + "Z"

    def esc(x):
        return html.escape("" if x is None else str(x))

    sev_lines = "".join(
        f"<li><b>{esc(k)}</b>: {esc(v)}</li>"
        for k, v in (summary.get("by_severity") or {}).items()
    )

    type_lines = "".join(
        f"<li><b>{esc(k)}</b>: {esc(v)}</li>"
        for k, v in (summary.get("by_type") or {}).items()
    )

    finding_sections = []

    for severity, severity_findings in grouped_findings:
        cards = []

        for finding in severity_findings:
            payload_block = ""
            evidence_block = ""
            affected_url = finding.get("affected_url") or finding.get("url") or ""
            affected_url_block = (
                "<div class='finding-block'>"
                "<div class='label'>Affected URL</div>"
                f"<div class='value break url-value'>{esc(affected_url) or '-'}</div>"
                "</div>"
            )

            payload_text = _format_display_value(finding.get("payload"))
            if payload_text:
                payload_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Payload</div>"
                    f"<pre>{esc(payload_text)}</pre>"
                    "</div>"
                )

            evidence_text = finding.get("evidence_text") or _format_display_value(finding.get("evidence"))
            if evidence_text:
                evidence_block = (
                    "<div class='finding-block'>"
                    "<div class='label'>Evidence</div>"
                    f"<pre>{esc(evidence_text)}</pre>"
                    "</div>"
                )

            cards.append(
                "<article class='finding-card'>"
                "<div class='finding-header'>"
                f"<div><span class='finding-index'>#{esc(finding.get('index'))}</span> "
                f"<span class='severity-badge severity-{esc(severity)}'>{esc(finding.get('severity'))}</span></div>"
                f"<h4>{esc(finding.get('vuln_type'))}</h4>"
                "</div>"
                f"{affected_url_block}"
                "<div class='finding-grid'>"
                f"<div><div class='label'>Parameter / location</div><div class='value'>{esc(finding.get('location')) or '-'}</div></div>"
                f"<div><div class='label'>Risk score</div><div class='value'>{esc(finding.get('risk_score')) or '-'}</div></div>"
                f"<div><div class='label'>Confidence</div><div class='value'>{esc(finding.get('confidence')) or '-'}</div></div>"
                "</div>"
                f"{payload_block}"
                f"{evidence_block}"
                "</article>"
            )

        finding_sections.append(
            "<section class='severity-group'>"
            f"<h3>{esc(severity.title())} ({esc(len(severity_findings))})</h3>"
            f"{''.join(cards)}"
            "</section>"
        )

    html_doc = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8"/>
<title>SentinelHunter Report {esc(scan_id)}</title>

<style>

body {{
font-family: Arial, sans-serif;
margin: 20px;
color: #222;
line-height: 1.5;
background: #fff;
}}

.meta {{
margin-bottom: 16px;
display: grid;
grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
gap: 8px 16px;
}}

.box {{
border: 1px solid #ddd;
padding: 16px;
border-radius: 8px;
margin-bottom: 16px;
background: #fafafa;
}}

h1, h2, h3, h4 {{
margin-top: 0;
}}

.summary-grid {{
display: grid;
grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
gap: 16px;
}}

.summary-list {{
margin: 0;
padding-left: 18px;
}}

pre {{
white-space: pre-wrap;
word-break: break-all;
margin: 0;
font-family: Consolas, "Courier New", monospace;
font-size: 12px;
background: #f4f4f4;
border: 1px solid #e1e1e1;
border-radius: 6px;
padding: 10px;
}}

.muted {{
color: #666;
font-size: 12px;
}}

.severity-group {{
margin-bottom: 20px;
}}

.finding-card {{
border: 1px solid #ddd;
border-radius: 8px;
padding: 14px;
margin-bottom: 12px;
background: #fff;
}}

.finding-header {{
display: flex;
justify-content: space-between;
align-items: flex-start;
gap: 12px;
margin-bottom: 10px;
}}

.finding-index {{
font-weight: bold;
margin-right: 8px;
}}

.severity-badge {{
display: inline-block;
padding: 2px 8px;
border-radius: 999px;
font-size: 12px;
font-weight: bold;
background: #ececec;
}}

.severity-critical, .severity-high {{
background: #f8d7da;
}}

.severity-medium {{
background: #fff3cd;
}}

.severity-low, .severity-info, .severity-informational {{
background: #d1ecf1;
}}

.finding-grid {{
display: grid;
grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
gap: 12px 16px;
margin-bottom: 12px;
}}

.label {{
font-size: 12px;
font-weight: bold;
color: #555;
margin-bottom: 4px;
text-transform: uppercase;
letter-spacing: 0.04em;
}}

.value {{
font-size: 14px;
}}

.break {{
word-break: break-all;
}}

.finding-block {{
margin-top: 10px;
}}

.url-value {{
font-family: Consolas, "Courier New", monospace;
}}

</style>

</head>

<body>

<h1>SentinelHunter Report</h1>

<div class="meta muted">
<div><b>Scan ID:</b> {esc(scan_id)}</div>
<div><b>Target:</b> {esc(target)}</div>
<div><b>Mode:</b> {esc(mode)}</div>
<div><b>Generated:</b> {esc(generated_at)}</div>
</div>

<div class="box">

<h2>Summary</h2>

<p><b>Total findings:</b> {esc(summary.get("total"))}</p>

<div class="summary-grid">

<div>
<h3>By severity</h3>
<ul class="summary-list">{sev_lines}</ul>
</div>

<div>
<h3>By type</h3>
<ul class="summary-list">{type_lines}</ul>
</div>

</div>
</div>

<div class="box">

<h2>Findings By Severity</h2>

{''.join(finding_sections) if finding_sections else '<p class="muted">No findings.</p>'}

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
