import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.crawler import run_crawler
from core.reporting.report_writer import write_html_report, write_json_report
from core.scanner import _crawl_execution_context
from core.scope import ScopeController


class RateLimitedRequestEngine:
    timeout = 1
    session = None

    def get(self, url, headers=None, use_cache=False):
        return {
            "status_code": 429,
            "headers": {},
            "body": "",
            "url": url,
            "error": None,
            "elapsed": 0.01,
        }


class CrawlerRateLimitDegradationTests(unittest.TestCase):
    def test_seed_rate_limit_is_marked_as_degraded_seed_only_fallback(self):
        target = "https://example.com/"
        scope = ScopeController(base_target=target, allow_subdomains=True)

        with patch("core.crawler.time.sleep", return_value=None):
            discovered, stats = run_crawler(
                target,
                depth=1,
                request_engine=RateLimitedRequestEngine(),
                scope_controller=scope,
                max_urls=35,
                return_stats=True,
            )

        self.assertEqual(discovered, ["https://example.com"])
        self.assertTrue(stats["discovery_degraded"])
        self.assertTrue(stats["seed_rate_limited"])
        self.assertTrue(stats["seed_only_fallback"])
        self.assertEqual(stats["seed_fetch_failure_reason"], "rate_limited")
        self.assertIn("seed_rate_limited", stats["degraded_reasons"])
        self.assertIn("seed_only_fallback", stats["degraded_reasons"])
        self.assertIn("limited_url_discovery", stats["degraded_reasons"])

    def test_degraded_crawl_stats_flow_into_execution_context_metadata(self):
        context = _crawl_execution_context({
            "crawl_stats": {
                "discovery_degraded": True,
                "degraded_reasons": [
                    "seed_rate_limited",
                    "seed_only_fallback",
                    "limited_url_discovery",
                ],
                "seed_fetch_failure_reason": "rate_limited",
                "seed_only_fallback": True,
                "seed_rate_limited": True,
            }
        })

        self.assertEqual(context["discovery_failure_reason"], "rate_limited")
        self.assertTrue(context["discovery_seed_only_fallback"])
        self.assertTrue(context["discovery_seed_rate_limited"])
        self.assertIn("seed_rate_limited", context["discovery_degraded_reasons"])

    def test_degraded_discovery_metadata_is_visible_in_reports(self):
        context = {
            "discovery_degraded": True,
            "discovery_degraded_reasons": ["seed_rate_limited", "seed_only_fallback"],
            "discovery_failure_reason": "rate_limited",
            "discovery_seed_only_fallback": True,
            "discovery_seed_rate_limited": True,
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = write_json_report(
                out_dir=temp_dir,
                scan_id="rate-limit-degraded",
                target="https://example.com/",
                mode="deep",
                findings=[],
                execution_context=context,
            )
            html_path = write_html_report(
                out_dir=temp_dir,
                scan_id="rate-limit-degraded",
                target="https://example.com/",
                mode="deep",
                findings=[],
                execution_context=context,
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_text = Path(html_path).read_text(encoding="utf-8")

        self.assertTrue(payload["execution_context"]["discovery_degraded"])
        self.assertEqual(payload["execution_context"]["discovery_failure_reason"], "rate_limited")
        self.assertIn("Discovery degraded", html_text)
        self.assertIn("seed_rate_limited, seed_only_fallback", html_text)

    def test_successful_discovery_is_not_marked_degraded(self):
        self.assertIsNone(_crawl_execution_context({
            "crawl_stats": {
                "discovery_degraded": False,
                "degraded_reasons": [],
            }
        }))


if __name__ == "__main__":
    unittest.main()
