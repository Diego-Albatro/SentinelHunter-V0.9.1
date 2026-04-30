import unittest
from unittest.mock import patch

from core.license_gate import (
    LicenseGateRequiredError,
    clear_license_gate_verified,
    mark_license_gate_verified,
)
from core.scan_controller import ScanController


RAW_KEY = "SH-RAW-SECRET-KEY"
RAW_DEVICE = "raw-device-fingerprint"


class RequestEngineReached(Exception):
    pass


class LicenseControllerGuardTests(unittest.TestCase):
    def setUp(self):
        clear_license_gate_verified()

    def tearDown(self):
        clear_license_gate_verified()

    def _controller(self):
        return ScanController(
            target="http://127.0.0.1/local-test",
            mode="quick",
            no_crawl=True,
            feature_groups={"core"},
        )

    def test_controller_run_blocks_without_gate_marker_before_request_engine(self):
        controller = self._controller()

        with patch("core.scan_controller.RequestEngine", side_effect=AssertionError("network should not start")):
            with self.assertRaises(LicenseGateRequiredError) as raised:
                controller.run()

        message = str(raised.exception)
        self.assertIn("license gate", message.lower())
        self.assertNotIn(RAW_KEY, message)
        self.assertNotIn(RAW_DEVICE, message)

    def test_controller_run_allows_when_gate_marker_is_set_without_real_network(self):
        mark_license_gate_verified({
            "license_prefix": "SH-RAW",
            "license_status": "active",
            "device_status": "active",
            "activation_id": 123,
        })
        controller = self._controller()

        with patch("core.scan_controller.RequestEngine", side_effect=RequestEngineReached):
            with self.assertRaises(RequestEngineReached):
                controller.run()

    def test_clear_marker_restores_controller_block(self):
        mark_license_gate_verified({
            "license_prefix": "SH-RAW",
            "license_status": "active",
            "device_status": "active",
        })
        clear_license_gate_verified()
        controller = self._controller()

        with patch("core.scan_controller.RequestEngine", side_effect=AssertionError("network should not start")):
            with self.assertRaises(LicenseGateRequiredError):
                controller.run()


if __name__ == "__main__":
    unittest.main()
