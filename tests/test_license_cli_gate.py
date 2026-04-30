import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core.scanner as scanner


class ReachedRunScan(Exception):
    pass


def _scan_argv():
    return [
        "sentinelhunter",
        "scan",
        "-u",
        "http://127.0.0.1/local-test",
        "-m",
        "quick",
        "--no-crawl",
        "--features",
        "core",
        "--report-formats",
        "json",
    ]


class LicenseCliGateTests(unittest.TestCase):
    def test_cli_gate_blocks_before_run_scan_without_license(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir, \
             patch.object(sys, "argv", _scan_argv()), \
             patch.dict("os.environ", {
                 "APPDATA": temp_dir,
             }, clear=True), \
             patch.object(scanner, "run_scan", side_effect=ReachedRunScan):

            result = scanner.main()

        self.assertEqual(result, 1)

    def test_cli_local_dev_bypass_reaches_existing_scan_path(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir, \
             patch.object(sys, "argv", _scan_argv()), \
             patch.dict("os.environ", {
                 "APPDATA": temp_dir,
                 "SENTINELHUNTER_ENV": "test",
                 "SENTINELHUNTER_LICENSE_BYPASS": "local-dev",
             }, clear=True), \
             patch.object(scanner, "run_scan", side_effect=ReachedRunScan):

            with self.assertRaises(ReachedRunScan):
                scanner.main()


if __name__ == "__main__":
    unittest.main()
