from core.logger import log_info


class WAFDetector:

    WAF_SIGNATURES = {

        "cloudflare": {
            "headers": ["cf-ray", "cf-cache-status", "server: cloudflare"],
            "body": ["cloudflare", "attention required"],
        },

        "akamai": {
            "headers": ["akamai", "akamai-ghost"],
            "body": ["reference #", "akamai"],
        },

        "aws_waf": {
            "headers": ["x-amzn-requestid", "x-amz-cf-id"],
            "body": ["aws waf"],
        },

        "imperva": {
            "headers": ["x-iinfo", "incap_ses"],
            "body": ["imperva", "incapsula"],
        },

        "fastly": {
            "headers": ["fastly", "x-served-by"],
            "body": ["fastly error"],
        },

        "f5_bigip": {
            "headers": ["bigip", "x-wa-info"],
            "body": ["f5 networks"],
        },

        "modsecurity": {
            "headers": ["mod_security", "modsecurity"],
            "body": ["mod_security"],
        },

        "sucuri": {
            "headers": ["x-sucuri-id", "x-sucuri-cache"],
            "body": ["sucuri web firewall"],
        }

    }

    @classmethod
    def detect(cls, headers, body):

        if not headers:
            return None

        headers_lower = {
            k.lower(): str(v).lower()
            for k, v in headers.items()
        }

        body_lower = (body or "").lower()

        for waf, sig in cls.WAF_SIGNATURES.items():

            # Header detection
            for h in sig["headers"]:
                for key, value in headers_lower.items():
                    if h in key or h in value:
                        log_info(f"[WAF] Detected via header: {waf}")
                        return waf

            # Body detection
            for marker in sig["body"]:
                if marker in body_lower:
                    log_info(f"[WAF] Detected via body: {waf}")
                    return waf

        return None