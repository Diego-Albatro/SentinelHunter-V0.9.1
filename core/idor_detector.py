from urllib.parse import urlparse, urlencode, urlunparse
from difflib import SequenceMatcher
from core.logger import log_info


class IDORDetector:

    OBJECT_PARAMS = {
        "id",
        "user_id",
        "uid",
        "account_id",
        "profile_id",
        "order_id",
        "customer_id"
    }

    @classmethod
    def should_test(cls, param):
        return param.lower() in cls.OBJECT_PARAMS

    @classmethod
    def build_url(cls, parsed, params):
        return urlunparse(parsed._replace(
            query=urlencode(params, doseq=True)
        ))

    @staticmethod
    def similarity(a, b):
        return SequenceMatcher(None, a, b).ratio()

    @classmethod
    def test(cls, target, parsed, base_params, param, request_engine):

        if not cls.should_test(param):
            return None

        try:

            log_info(f"[IDOR] Testing parameter: {param}")

            # ---------------------------------------
            # Baseline request
            # ---------------------------------------
            base_params[param] = ["1"]
            baseline_url = cls.build_url(parsed, base_params)

            baseline_response = request_engine.get(baseline_url)

            if not baseline_response:
                return None

            baseline_body = baseline_response.get("body", "")
            baseline_status = baseline_response.get("status_code", 0)

            # ---------------------------------------
            # Control request (detect if param matters)
            # ---------------------------------------
            control_params = dict(base_params)
            control_params[param] = ["1"]

            control_url = cls.build_url(parsed, control_params)

            control_response = request_engine.get(control_url)

            if not control_response:
                return None

            control_body = control_response.get("body", "")
            control_status = control_response.get("status_code", 0)

            # If parameter doesn't influence response skip
            if baseline_body == control_body and baseline_status == control_status:
                return None

            # ---------------------------------------
            # Second object request
            # ---------------------------------------
            test_params = dict(base_params)
            test_params[param] = ["2"]

            test_url = cls.build_url(parsed, test_params)

            test_response = request_engine.get(test_url)

            if not test_response:
                return None

            test_body = test_response.get("body", "")
            test_status = test_response.get("status_code", 0)

            # ---------------------------------------
            # Basic sanity checks
            # ---------------------------------------
            if len(baseline_body) < 200 or len(test_body) < 200:
                return None

            if baseline_status != test_status:
                return None

            similarity = cls.similarity(baseline_body, test_body)

            log_info(f"[IDOR] similarity={similarity:.2f}")

            # ---------------------------------------
            # Burp-like similarity logic
            # ---------------------------------------
            if 0.60 < similarity < 0.95:

                return {
                    "type": "idor_possible",
                    "param": param,
                    "url": test_url
                }

        except Exception:
            pass

        return None