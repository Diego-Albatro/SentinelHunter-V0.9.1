# core/request_budget.py

import threading


class RequestBudget:
    """
    Simple thread-safe request budget controller.
    Prevents excessive request explosion inside ActiveStage.
    """

    MODE_LIMITS = {
        "quick": 40,
        "balanced": 120,
        "deep": 350
    }

    def __init__(self, mode="quick"):
        self.mode = mode.lower()
        self.max_requests = self.MODE_LIMITS.get(self.mode, 40)
        self._lock = threading.Lock()
        self._used = 0

    def allow(self):
        """
        Returns True if request is allowed.
        Decrements remaining budget.
        """
        with self._lock:
            if self._used >= self.max_requests:
                return False
            self._used += 1
            return True

    def remaining(self):
        with self._lock:
            return self.max_requests - self._used