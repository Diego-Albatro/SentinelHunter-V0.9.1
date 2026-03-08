import re


class JSSecretExtractor:

    SECRET_PATTERNS = {

        "aws_access_key": re.compile(r'AKIA[0-9A-Z]{16}'),

        "google_api_key": re.compile(r'AIza[0-9A-Za-z\-_]{35}'),

        "stripe_live_key": re.compile(r'sk_live_[0-9a-zA-Z]{24}'),

        "stripe_test_key": re.compile(r'sk_test_[0-9a-zA-Z]{24}'),

        "firebase_key": re.compile(r'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}'),

        "jwt_token": re.compile(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'),

        "generic_api_key": re.compile(
            r'(?i)(api_key|apikey|secret|token)["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,})'
        )
    }

    @classmethod
    def extract(cls, content):

        findings = []

        if not content:
            return findings

        for secret_type, pattern in cls.SECRET_PATTERNS.items():

            try:
                matches = pattern.findall(content)
            except Exception:
                continue

            if not matches:
                continue

            for match in matches:

                if isinstance(match, tuple):
                    value = match[-1]
                else:
                    value = match

                findings.append({
                    "type": secret_type,
                    "value": value[:60]  # truncate long secrets
                })

        return findings