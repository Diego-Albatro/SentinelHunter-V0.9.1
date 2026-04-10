import json
import os
import uuid

from core.scan_controller import ScanController
from core.reporting.report_writer import write_json_report, write_html_report

target = os.environ["SH_TARGET"]
mode = os.environ["SH_MODE"]
profiles = json.loads(os.environ.get("SH_AUTH_CONTEXTS", "{}"))

controller = ScanController(
    target=target,
    mode=mode,
    auth_context_profiles=profiles
)

result = controller.run()

if isinstance(result, tuple) and len(result) == 2:
    scan_id, results = result
else:
    scan_id = str(uuid.uuid4())
    results = result

if isinstance(results, list):
    findings_list = results
elif isinstance(results, dict):
    findings_list = results.get("findings") or []
else:
    findings_list = []

out_dir = os.path.join(os.getcwd(), "reports")
os.makedirs(out_dir, exist_ok=True)

scan_id = str(uuid.uuid4())

print(f"[Report] Starting generation (findings_count={len(findings_list)})")

json_path = write_json_report(
    out_dir=out_dir,
    scan_id=scan_id,
    target=target,
    mode="self_test",
    findings=findings_list
)
print(f"[Report] JSON saved: {json_path}")

html_path = write_html_report(
    out_dir=out_dir,
    scan_id=scan_id,
    target=target,
    mode="self_test",
    findings=findings_list
)
print(f"[Report] HTML saved: {html_path}")
