import json
import hmac
import hashlib

SECRET_KEY = b"sentinelhunter_pro_license_key"

email = "customer@email.com"
tier = "pro"

payload = {
    "tier": tier,
    "email": email
}

payload_bytes = json.dumps(payload, sort_keys=True).encode()

signature = hmac.new(
    SECRET_KEY,
    payload_bytes,
    hashlib.sha256
).hexdigest()

payload["signature"] = signature

print(json.dumps(payload, indent=4))