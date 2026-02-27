# core/rate_limiter.py

import time
from threading import Lock


class RateLimiter:
    """
    Controls request rate to avoid overwhelming targets.
    Thread-safe.
    """

    def __init__(self, requests_per_second: float = 5.0):
        self.delay = 1.0 / requests_per_second if requests_per_second > 0 else 0
        self.lock = Lock()
        self.last_request_time = 0

    def wait(self):
        with self.lock:
            now = time.time()
            elapsed = now - self.last_request_time

            if elapsed < self.delay:
                time.sleep(self.delay - elapsed)

            self.last_request_time = time.time()