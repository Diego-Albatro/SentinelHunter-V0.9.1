# core/oob/oob_registry.py

import threading
import time


class OOBRegistry:

    def __init__(self):
        self._lock = threading.Lock()
        self._tokens = {}

    def register(self, token, timeout=120):
        with self._lock:
            self._tokens[token] = {
                "confirmed": False,
                "timestamp": time.time(),
                "timeout": timeout
            }

    def confirm(self, token):
        with self._lock:
            if token in self._tokens:
                self._tokens[token]["confirmed"] = True

    def is_confirmed(self, token):
        with self._lock:
            return self._tokens.get(token, {}).get("confirmed", False)

    def cleanup(self):
        now = time.time()
        with self._lock:
            expired = [
                t for t, v in self._tokens.items()
                if now - v["timestamp"] > v["timeout"]
            ]
            for t in expired:
                del self._tokens[t]


# 🔥 Global shared instance
registry = OOBRegistry()