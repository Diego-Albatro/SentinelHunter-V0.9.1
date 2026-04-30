from pathlib import Path
import tempfile
import unittest

from core.device_fingerprint import derive_device_fingerprint, get_device_fingerprint


class DeviceFingerprintTests(unittest.TestCase):
    def test_device_fingerprint_is_stable_with_mocked_platform_id(self):
        first = get_device_fingerprint(platform_identifier="  MOCK-MACHINE-ID  ")
        second = get_device_fingerprint(platform_identifier="mock-machine-id")

        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)

    def test_device_fingerprint_does_not_expose_raw_identifier(self):
        raw_identifier = "mock-raw-platform-identifier"

        fingerprint = derive_device_fingerprint(raw_identifier)

        self.assertNotIn(raw_identifier, fingerprint)
        self.assertNotEqual(fingerprint, raw_identifier)

    def test_fallback_install_id_is_stored_without_hardware_details(self):
        with tempfile.TemporaryDirectory(dir=str(Path.cwd())) as temp_dir:
            env = {"APPDATA": temp_dir}

            first = get_device_fingerprint(env=env, platform_identifier="")
            second = get_device_fingerprint(env=env, platform_identifier="")

            install_id_path = Path(temp_dir) / "SentinelHunter" / "install.id"
            exists = install_id_path.exists()
            stored = install_id_path.read_text(encoding="utf-8").strip()

        self.assertEqual(first, second)
        self.assertTrue(exists)
        self.assertEqual(len(stored), 64)
        self.assertNotIn("machine", stored.lower())
        self.assertNotIn("host", stored.lower())
        self.assertNotIn(stored, first)


if __name__ == "__main__":
    unittest.main()
