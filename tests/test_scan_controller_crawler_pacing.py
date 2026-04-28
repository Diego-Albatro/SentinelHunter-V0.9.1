import unittest
from types import SimpleNamespace
from unittest.mock import patch

from core.scan_controller import (
    DEEP_CUSTOM_SCAN_TIME_BUDGET_SECONDS,
    ScanController,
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

    def test_deep_custom_small_url_scan_gets_runtime_budget(self):
        controller = ScanController(
            target="https://example.com/",
            mode="deep",
            effective_mode="deep",
            max_urls_override=10,
        )

        self.assertEqual(
            controller._resolve_scan_time_budget_seconds(),
            DEEP_CUSTOM_SCAN_TIME_BUDGET_SECONDS,
        )

    def test_balanced_scan_does_not_get_deep_runtime_budget(self):
        controller = ScanController(
            target="https://example.com/",
            mode="balanced",
            effective_mode="balanced",
            max_urls_override=10,
        )

        self.assertIsNone(controller._resolve_scan_time_budget_seconds())

    def test_scan_time_budget_reaches_graceful_stop_state(self):
        controller = ScanController(
            target="https://example.com/",
            mode="deep",
            effective_mode="deep",
            max_urls_override=10,
        )
        controller._scan_start = 100.0
        controller._scan_time_budget_seconds = DEEP_CUSTOM_SCAN_TIME_BUDGET_SECONDS

        with patch("core.scan_controller.time.time", return_value=100.0 + DEEP_CUSTOM_SCAN_TIME_BUDGET_SECONDS + 1):
            self.assertTrue(controller._scan_time_budget_reached())


if __name__ == "__main__":
    unittest.main()
