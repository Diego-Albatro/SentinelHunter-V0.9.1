import uuid
import requests
import time
import threading


class OOBTokenManager:

    def __init__(self, log_url=None):
        self.log_url = log_url
        self._triggered_tokens = set()
        self._lock = threading.Lock()

    # ============================================================
    # TOKEN GENERATION
    # ============================================================

    @staticmethod
    def generate_token():
        """
        Generates unique OOB token for SSRF/RCE tracking.
        """
        return uuid.uuid4().hex

    # ============================================================
    # LOCAL HTTP LISTENER MODE (push-based)
    # ============================================================

    def mark_triggered(self, token):
        with self._lock:
            self._triggered_tokens.add(token)

    def was_triggered(self, token):
        with self._lock:
            return token in self._triggered_tokens

    # ============================================================
    # REMOTE LOG POLLING MODE (pull-based)
    # ============================================================

    def wait_for_trigger(self, token, timeout=15, poll_interval=2):

        start_time = time.time()

        while time.time() - start_time < timeout:

            if self.was_triggered(token):
                return True

            if self.log_url:
                try:
                    response = requests.get(self.log_url, timeout=5)
                    if response.status_code == 200 and token in response.text:
                        return True
                except requests.RequestException:
                    pass

            time.sleep(poll_interval)

        return False


# ============================================================
# MODULE-LEVEL EXPORT (THIS FIXES YOUR IMPORT ERROR)
# ============================================================

def generate_token():
    """
    Backward-compatible module-level function.
    Required for:
    from core.oob.token_manager import generate_token
    """
    return OOBTokenManager.generate_token()