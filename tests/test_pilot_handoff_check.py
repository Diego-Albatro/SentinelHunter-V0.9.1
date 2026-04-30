from io import StringIO
from pathlib import Path
import inspect
import json
import tempfile
import unittest

import tools.pilot_handoff_check as pilot_handoff_check


def _valid_report(**overrides):
    report = {
        "generated_at_utc": "2026-04-30T00:00:00Z",
        "generated_at_local": "2026-04-30T06:00:00+06:00",
        "timezone": "Bangladesh Standard Time",
        "discovery_quality": "normal",
        "auth_quality": "none",
        "report_confidence": "medium",
        "input_quality": "medium",
        "business_logic_quality": "none",
        "client_ready": True,
        "client_ready_blockers": [],
        "quality_warnings": [],
        "validated_findings": 1,
        "validated_auth_findings": 0,
    }
    report.update(overrides)
    return report


def _run_tool(report):
    with tempfile.TemporaryDirectory() as temp_dir:
        report_path = Path(temp_dir) / "report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        stdout = StringIO()
        exit_code = pilot_handoff_check.main(["--report", str(report_path)], stdout=stdout)
        return exit_code, json.loads(stdout.getvalue())


class PilotHandoffCheckTests(unittest.TestCase):
    def test_handoff_ready_report_passes(self):
        exit_code, payload = _run_tool(_valid_report())

        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["status"], "handoff_ready")
        self.assertEqual(payload["missing_fields"], [])

    def test_low_confidence_report_internal_only(self):
        exit_code, payload = _run_tool(_valid_report(report_confidence="low"))

        self.assertEqual(exit_code, 1)
        self.assertIn(payload["status"], {"internal_only", "internal_review"})

    def test_missing_required_fields_invalid(self):
        report = _valid_report()
        report.pop("report_confidence")
        report.pop("auth_quality")

        exit_code, payload = _run_tool(report)

        self.assertEqual(exit_code, 2)
        self.assertEqual(payload["status"], "invalid")
        self.assertIn("report_confidence", payload["missing_fields"])
        self.assertIn("auth_quality", payload["missing_fields"])

    def test_client_not_ready_includes_blockers(self):
        exit_code, payload = _run_tool(_valid_report(
            client_ready=False,
            client_ready_blockers=["input_quality_low", "no_client_reportable_findings"],
        ))

        self.assertEqual(exit_code, 1)
        self.assertEqual(payload["status"], "internal_review")
        self.assertIn("input_quality_low", payload["client_ready_blockers"])

    def test_tool_has_no_network_or_process_imports(self):
        source = inspect.getsource(pilot_handoff_check)

        for forbidden in ("requests", "urllib", "http.client", "aiohttp", "socket", "subprocess"):
            self.assertNotIn(f"import {forbidden}", source)
            self.assertNotIn(f"from {forbidden}", source)

    def test_documentation_excludes_gui_exe(self):
        doc_path = Path(__file__).resolve().parents[1] / "docs" / "pilot_handoff_package.md"
        text = doc_path.read_text(encoding="utf-8").lower()

        self.assertIn("gui/exe is intentionally excluded", text)
        self.assertIn("pilot handoff phase", text)


if __name__ == "__main__":
    unittest.main()
