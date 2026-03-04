import json
import os
import hmac
import hashlib


class LicenseManager:

    SECRET_KEY = b"sentinelhunter_pro_license_key"

    def __init__(self):

        self.license_path = os.path.expanduser(
            "~/.sentinelhunter/license.json"
        )

        os.makedirs(os.path.dirname(self.license_path), exist_ok=True)

        self.license_data = self._load_license()

    # ---------------------------------------------------------

    def _load_license(self):

        if not os.path.exists(self.license_path):
            return {"tier": "free"}

        try:
            with open(self.license_path, "r") as f:
                data = json.load(f)

            if self._verify_signature(data):
                return data

        except Exception:
            pass

        return {"tier": "free"}

    # ---------------------------------------------------------

    def _verify_signature(self, data):

        signature = data.get("signature")

        if not signature:
            return False

        payload = {
            "tier": data.get("tier"),
            "email": data.get("email")
        }

        payload_bytes = json.dumps(payload, sort_keys=True).encode()

        expected = hmac.new(
            self.SECRET_KEY,
            payload_bytes,
            hashlib.sha256
        ).hexdigest()

        return hmac.compare_digest(expected, signature)

    # ---------------------------------------------------------

    def get_tier(self):
        return self.license_data.get("tier", "free")

    def is_paid(self):
        return self.get_tier() == "pro"