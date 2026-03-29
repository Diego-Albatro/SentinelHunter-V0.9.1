# core/adaptive_profile.py

import time


class AdaptiveScanProfile:

    def __init__(self, request_engine, target, precomputed_avg_latency=None):
        self.request_engine = request_engine
        self.target = target

        self._initialized = False

        self.avg_latency = 0
        self.tier = "normal"

        if precomputed_avg_latency is not None:
            self.avg_latency = precomputed_avg_latency
            self._initialized = True
            self._classify()
        else:
            # Ensure profiling runs only once
            self._initialize_profile()

    # ---------------------------------------------------------
    # Initialization guard
    # ---------------------------------------------------------

    def _initialize_profile(self):

        if self._initialized:
            return

        self._initialized = True

        self._measure_latency()
        self._classify()

    # ---------------------------------------------------------
    # Baseline latency measurement (safe, minimal impact)
    # ---------------------------------------------------------

    def _measure_latency(self):
        samples = []

        try:
            for _ in range(3):
                start = time.time()
                self.request_engine.get(self.target)
                samples.append(time.time() - start)

            if samples:
                self.avg_latency = sum(samples) / len(samples)

        except Exception:
            self.avg_latency = 1.0  # fallback safe default

    # ---------------------------------------------------------
    # Tier classification
    # ---------------------------------------------------------

    def _classify(self):

        if self.avg_latency < 0.3:
            self.tier = "fast"
        elif self.avg_latency < 0.8:
            self.tier = "normal"
        elif self.avg_latency < 1.5:
            self.tier = "slow"
        else:
            self.tier = "very_slow"

    # ---------------------------------------------------------
    # Feature toggles (purely additive)
    # ---------------------------------------------------------

    def allow_boolean_cluster(self):
        return self.tier in ["fast", "normal"]

    def allow_ssti(self):
        return self.tier == "fast"

    def max_ssrf_payloads(self):
        if self.tier == "fast":
            return 20
        elif self.tier == "normal":
            return 10
        elif self.tier == "slow":
            return 5
        return 3
