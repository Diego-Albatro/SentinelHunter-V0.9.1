import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.crawler import run_crawler
from core.reporting.report_writer import write_html_report, write_json_report
from core.scanner import _crawl_execution_context
from core.scope import ScopeController


class FakeRecoveryRequestEngine:
    timeout = 1

    def __init__(self, responses=None, default_response=None):
        self.responses = dict(responses or {})
        self.default_response = dict(default_response or {
            "status_code": 404,
            "headers": {"Content-Type": "text/html"},
            "body": "not found",
            "error": None,
            "elapsed": 0.01,
        })
        self.session = None
        self.calls = []

    def get(self, url, headers=None, use_cache=False):
        self.calls.append(url)
        response = dict(self.responses.get(url) or self.default_response)
        response.setdefault("headers", {"Content-Type": "text/html"})
        response.setdefault("body", "")
        response.setdefault("error", None)
        response.setdefault("elapsed", 0.01)
        response["url"] = response.get("url") or url
        return response


def _html_with_links(count):
    links = "\n".join(
        f'<a href="/account/{index}?id={index}">Account {index}</a>'
        for index in range(1, count + 1)
    )
    return f"<html><body>{links}</body></html>"


class DiscoveryQualityTests(unittest.TestCase):
    def test_seed_only_discovery_returns_seed_only_quality(self):
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        engine = FakeRecoveryRequestEngine(default_response={
            "status_code": 429,
            "headers": {"Content-Type": "text/html"},
            "body": "",
            "error": None,
            "elapsed": 0.01,
        })

        with patch("core.crawler.time.sleep", return_value=None):
            discovered, stats = run_crawler(
                target,
                depth=4,
                request_engine=engine,
                scope_controller=scope,
                max_urls=10,
                return_stats=True,
            )

        self.assertEqual(discovered, ["https://example.com/start"])
        self.assertEqual(stats["discovery_quality"], "seed_only")
        self.assertTrue(stats["seed_only"])
        self.assertTrue(stats["discovery_degraded"])

    def test_rate_limited_seed_records_degraded_reason(self):
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        engine = FakeRecoveryRequestEngine(default_response={
            "status_code": 429,
            "headers": {"Content-Type": "text/html"},
            "body": "",
            "error": None,
            "elapsed": 0.01,
        })

        with patch("core.crawler.time.sleep", return_value=None):
            _discovered, stats = run_crawler(
                target,
                depth=4,
                request_engine=engine,
                scope_controller=scope,
                max_urls=10,
                return_stats=True,
            )

        self.assertIn("seed_rate_limited", stats["degraded_reasons"])
        self.assertIn("sitemap.xml", stats["recovery_sources_attempted"])
        self.assertIn("known_safe_paths", stats["recovery_sources_attempted"])

    def test_recovery_sources_are_attempted_only_when_degraded(self):
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        engine = FakeRecoveryRequestEngine(responses={
            target: {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": _html_with_links(12),
                "error": None,
                "elapsed": 0.01,
            }
        })

        with patch("core.crawler.time.sleep", return_value=None):
            discovered, stats = run_crawler(
                target,
                depth=1,
                request_engine=engine,
                scope_controller=scope,
                max_urls=10,
                return_stats=True,
            )

        self.assertGreater(len(discovered), 1)
        self.assertFalse(stats["seed_only"])
        self.assertEqual(stats["recovery_sources_attempted"], [])

    def test_recovery_respects_max_urls(self):
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        sitemap_body = """<?xml version="1.0"?>
        <urlset>
          <url><loc>https://example.com/account</loc></url>
          <url><loc>https://example.com/login</loc></url>
          <url><loc>https://example.com/cart</loc></url>
        </urlset>"""
        engine = FakeRecoveryRequestEngine(
            responses={
                target: {
                    "status_code": 429,
                    "headers": {"Content-Type": "text/html"},
                    "body": "",
                    "error": None,
                    "elapsed": 0.01,
                },
                "https://example.com/sitemap.xml": {
                    "status_code": 200,
                    "headers": {"Content-Type": "application/xml"},
                    "body": sitemap_body,
                    "error": None,
                    "elapsed": 0.01,
                },
            },
        )

        with patch("core.crawler.time.sleep", return_value=None):
            discovered, stats = run_crawler(
                target,
                depth=4,
                request_engine=engine,
                scope_controller=scope,
                max_urls=3,
                return_stats=True,
            )

        self.assertLessEqual(len(discovered), 3)
        self.assertLessEqual(stats["selected_url_count"], 3)
        self.assertEqual(stats["requested_url_cap"], 3)

    def test_report_metadata_includes_discovery_quality_and_generated_at(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            report_path = write_json_report(
                tmp_dir,
                "scan-1",
                "https://example.com",
                "deep",
                [],
                execution_context={
                    "discovery_quality": "seed_only",
                    "discovery_degraded": True,
                    "discovery_degraded_reasons": ["seed_rate_limited"],
                    "discovered_url_count": 1,
                    "selected_url_count": 1,
                    "requested_url_cap": 10,
                    "seed_only": True,
                    "coverage_warning": "only 1 URL discovered; coverage is seed-only",
                },
            )

            payload = json.loads(Path(report_path).read_text(encoding="utf-8"))

        self.assertIn("generated_at", payload)
        self.assertIn("generated_at_utc", payload)
        self.assertEqual(payload["discovery_quality"], "seed_only")
        self.assertEqual(payload["selected_url_count"], 1)

    def test_discovery_metadata_counts_are_not_null_when_available(self):
        context = _crawl_execution_context({
            "crawl_stats": {
                "discovery_quality": "normal",
                "discovery_degraded": False,
                "discovered_url_count": 17,
                "selected_url_count": 10,
                "requested_url_cap": 10,
                "recovery_urls_added": 0,
            }
        })

        with tempfile.TemporaryDirectory() as tmp_dir:
            json_path = write_json_report(
                tmp_dir,
                "scan-counts",
                "https://example.com",
                "deep",
                [],
                execution_context=context,
            )
            html_path = write_html_report(
                tmp_dir,
                "scan-counts",
                "https://example.com",
                "deep",
                [],
                execution_context=context,
            )
            payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
            html_text = Path(html_path).read_text(encoding="utf-8")

        self.assertEqual(payload["discovered_url_count"], 17)
        self.assertEqual(payload["selected_url_count"], 10)
        self.assertEqual(payload["requested_url_cap"], 10)
        self.assertEqual(payload["recovery_urls_added"], 0)
        self.assertIn("<li><b>URLs selected</b>: 10</li>", html_text)
        self.assertIn("<li><b>URL cap</b>: 10</li>", html_text)
        self.assertIn("<li><b>Discovered URLs</b>: 17</li>", html_text)
        self.assertIn("<li><b>Recovery URLs added</b>: 0</li>", html_text)

    def test_normal_discovery_is_not_marked_seed_only(self):
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        engine = FakeRecoveryRequestEngine(responses={
            target: {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": _html_with_links(8),
                "error": None,
                "elapsed": 0.01,
            }
        })

        with patch("core.crawler.time.sleep", return_value=None):
            _discovered, stats = run_crawler(
                target,
                depth=1,
                request_engine=engine,
                scope_controller=scope,
                max_urls=8,
                return_stats=True,
            )

        self.assertFalse(stats["seed_only"])
        self.assertNotEqual(stats["discovery_quality"], "seed_only")


if __name__ == "__main__":
    unittest.main()
