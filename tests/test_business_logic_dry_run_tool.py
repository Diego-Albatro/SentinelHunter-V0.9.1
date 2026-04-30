from io import StringIO
from pathlib import Path
import inspect
import json
import tempfile
import unittest

import tools.business_logic_dry_run as dry_run_tool


def _manifest():
    return {
        "workflow": "coupon_reuse_check",
        "rule": "one_coupon_use_per_user",
        "target": "http://localhost:3000/rest/basket/coupon",
        "method": "POST",
        "safe_test_coupon": "TEST10",
        "expected_behavior": "second_use_rejected",
        "evidence_required": [
            "first_use_success",
            "second_use_success",
            "cart_total_before",
            "cart_total_after_first",
            "cart_total_after_second",
            "controlled_test",
            "authorization_confirmed",
        ],
        "max_replays": 1,
    }


def _write_json(path, data):
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def _run_tool(manifest_data, evidence_data):
    with tempfile.TemporaryDirectory() as temp_dir:
        manifest_path = Path(temp_dir) / "manifest.json"
        evidence_path = Path(temp_dir) / "evidence.json"
        if isinstance(manifest_data, str):
            manifest_path.write_text(manifest_data, encoding="utf-8")
        else:
            _write_json(manifest_path, manifest_data)
        if isinstance(evidence_data, str):
            evidence_path.write_text(evidence_data, encoding="utf-8")
        else:
            _write_json(evidence_path, evidence_data)

        stdout = StringIO()
        exit_code = dry_run_tool.main(
            ["--manifest", str(manifest_path), "--evidence", str(evidence_path)],
            stdout=stdout,
        )
        return exit_code, json.loads(stdout.getvalue())


class BusinessLogicDryRunToolTests(unittest.TestCase):
    def test_confirmed_coupon_reuse_outputs_confirmed_and_finding(self):
        exit_code, payload = _run_tool(_manifest(), {
            "first_use_success": True,
            "second_use_success": True,
            "cart_total_before": 100,
            "cart_total_after_first": 90,
            "cart_total_after_second": 80,
            "controlled_test": True,
            "authorization_confirmed": True,
        })

        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["status"], "confirmed")
        self.assertEqual(payload["finding"]["vuln_type"], "business_logic_bug")

    def test_expected_behavior_outputs_internal_or_not_confirmed(self):
        exit_code, payload = _run_tool(_manifest(), {
            "first_use_success": True,
            "second_use_success": False,
            "cart_total_before": 100,
            "cart_total_after_first": 90,
            "cart_total_after_second": 90,
            "controlled_test": True,
            "authorization_confirmed": True,
        })

        self.assertEqual(exit_code, 1)
        self.assertIn(payload["status"], {"internal_review", "not_confirmed"})
        self.assertNotIn("finding", payload)

    def test_invalid_manifest_exits_2(self):
        exit_code, payload = _run_tool({"workflow": "coupon_reuse_check"}, {})

        self.assertEqual(exit_code, 2)
        self.assertEqual(payload["status"], "manifest_invalid")
        self.assertTrue(payload["errors"])

    def test_bad_json_exits_2(self):
        exit_code, payload = _run_tool("{not-valid-json", {})

        self.assertEqual(exit_code, 2)
        self.assertEqual(payload["status"], "input_error")

    def test_tool_has_no_network_imports(self):
        source = inspect.getsource(dry_run_tool)

        for forbidden in ("requests", "urllib", "http.client", "aiohttp", "socket", "subprocess"):
            self.assertNotIn(f"import {forbidden}", source)
            self.assertNotIn(f"from {forbidden}", source)


if __name__ == "__main__":
    unittest.main()
