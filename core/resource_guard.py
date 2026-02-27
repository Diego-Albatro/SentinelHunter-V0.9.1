"""
Resource Guard Layer
Prevents runaway scans, infinite mutation, and resource exhaustion.
LOCKED STABILITY LAYER
"""

import time


class ResourceGuard:

    MAX_FINDINGS = 100
    MAX_REQUESTS = 500
    MAX_MUTATION_DEPTH = 3
    MAX_SCAN_TIME_SECONDS = 120

    def __init__(self):
        self.start_time = time.time()
        self.findings_count = 0
        self.request_count = 0

    # ---------- TIME CONTROL ----------

    def check_timeout(self):
        elapsed = time.time() - self.start_time
        if elapsed > self.MAX_SCAN_TIME_SECONDS:
            raise TimeoutError("Scan exceeded maximum allowed time")

    # ---------- FINDINGS CONTROL ----------

    def increment_findings(self):
        self.findings_count += 1
        if self.findings_count > self.MAX_FINDINGS:
            raise RuntimeError("Maximum findings limit reached")

    # ---------- REQUEST CONTROL ----------

    def increment_requests(self):
        self.request_count += 1
        if self.request_count > self.MAX_REQUESTS:
            raise RuntimeError("Maximum request limit reached")

    # ---------- MUTATION CONTROL ----------

    def validate_mutation_depth(self, depth):
        if depth > self.MAX_MUTATION_DEPTH:
            raise ValueError("Mutation depth exceeded allowed maximum")
