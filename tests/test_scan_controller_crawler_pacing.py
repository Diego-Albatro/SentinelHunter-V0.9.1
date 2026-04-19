import unittest
from types import SimpleNamespace

from core.scan_controller import (
    FAST_BASELINE_CRAWLER_COOLDOWN_SECONDS,
    RATE_LIMITED_BASELINE_CRAWLER_COOLDOWN_SECONDS,
    _baseline_to_crawler_cooldown,
    _share_baseline_pacing_state,
)


class ScanControllerCrawlerPacingTests(unittest.TestCase):
    def test_fast_baseline_adds_startup_spacing_before_crawler_seed(self):
        cooldown, reason = _baseline_to_crawler_cooldown(
            avg_latency=0.2,
            baseline_response={"status_code": 200, "headers": {}},
            baseline_completed_at=100.0,
            now=100.0,
        )

        self.assertEqual(reason, "fast_baseline")
        self.assertGreaterEqual(cooldown, FAST_BASELINE_CRAWLER_COOLDOWN_SECONDS)

    def test_elapsed_time_after_baseline_reduces_remaining_spacing(self):
        cooldown, reason = _baseline_to_crawler_cooldown(
            avg_latency=0.2,
            baseline_response={"status_code": 200, "headers": {}},
            baseline_completed_at=100.0,
            now=100.5,
        )

        self.assertEqual(reason, "fast_baseline")
        self.assertAlmostEqual(cooldown, FAST_BASELINE_CRAWLER_COOLDOWN_SECONDS - 0.5)

    def test_high_latency_baseline_does_not_add_normal_case_delay(self):
        cooldown, reason = _baseline_to_crawler_cooldown(
            avg_latency=1.25,
            baseline_response={"status_code": 200, "headers": {}},
            baseline_completed_at=100.0,
            now=100.0,
        )

        self.assertEqual(cooldown, 0.0)
        self.assertIsNone(reason)

    def test_retry_after_from_baseline_rate_limit_controls_crawler_delay(self):
        cooldown, reason = _baseline_to_crawler_cooldown(
            avg_latency=0.1,
            baseline_response={"status_code": 429, "headers": {"Retry-After": "3"}},
            baseline_completed_at=100.0,
            now=100.0,
        )

        self.assertEqual(reason, "retry_after")
        self.assertEqual(cooldown, 3.0)

    def test_rate_limited_baseline_without_retry_after_uses_safe_minimum(self):
        cooldown, reason = _baseline_to_crawler_cooldown(
            avg_latency=0.1,
            baseline_response={"status_code": 429, "headers": {}},
            baseline_completed_at=100.0,
            now=100.0,
        )

        self.assertEqual(reason, "baseline_429")
        self.assertEqual(cooldown, RATE_LIMITED_BASELINE_CRAWLER_COOLDOWN_SECONDS)

    def test_baseline_rate_limiter_timestamp_is_shared_with_crawler_engine(self):
        baseline_engine = SimpleNamespace(
            rate_limiter=SimpleNamespace(last_request_time=123.456)
        )
        crawler_engine = SimpleNamespace(
            rate_limiter=SimpleNamespace(last_request_time=0.0)
        )

        _share_baseline_pacing_state(baseline_engine, crawler_engine)

        self.assertEqual(crawler_engine.rate_limiter.last_request_time, 123.456)


if __name__ == "__main__":
    unittest.main()
