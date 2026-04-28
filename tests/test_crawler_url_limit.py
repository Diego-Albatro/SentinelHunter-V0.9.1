import unittest
from unittest.mock import patch

from core.crawler import run_crawler
from core.scope import ScopeController


class FakeRequestEngine:
    timeout = 1

    def __init__(self, html, on_get=None):
        self.html = html
        self.on_get = on_get
        self.session = None
        self.calls = []

    def get(self, url, headers=None, use_cache=False):
        self.calls.append(url)
        if self.on_get:
            self.on_get(url)

        return {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body": self.html,
            "url": url,
            "error": None,
            "elapsed": 0.01,
        }


def _html_with_links(count):
    links = "\n".join(
        f'<a href="/account/{index}?id={index}">Account {index}</a>'
        for index in range(1, count + 1)
    )
    return f"<html><body>{links}</body></html>"


def _crawl_with_limit(max_urls):
    target = "https://example.com/start"
    scope = ScopeController(base_target=target, allow_subdomains=True)
    engine = FakeRequestEngine(_html_with_links(50))

    with patch("core.crawler.time.sleep", return_value=None):
        return run_crawler(
            target,
            depth=1,
            request_engine=engine,
            scope_controller=scope,
            max_urls=max_urls,
        )


class CrawlerUrlLimitTests(unittest.TestCase):
    def test_balanced_limit_still_caps_at_twenty(self):
        discovered = _crawl_with_limit(20)

        self.assertEqual(len(discovered), 20)

    def test_deep_limit_can_exceed_twenty_and_honor_thirty_five(self):
        discovered = _crawl_with_limit(35)

        self.assertEqual(len(discovered), 35)

    def test_custom_limit_is_respected_by_final_handoff(self):
        discovered = _crawl_with_limit(25)

        self.assertEqual(len(discovered), 25)

    def test_explicit_target_is_preserved_first(self):
        discovered = _crawl_with_limit(35)

        self.assertEqual(discovered[0], "https://example.com/start")

    def test_deep_crawl_stops_fetching_when_url_cap_is_reached(self):
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        engine = FakeRequestEngine(_html_with_links(50))

        with patch("core.crawler.time.sleep", return_value=None):
            discovered, stats = run_crawler(
                target,
                depth=4,
                request_engine=engine,
                scope_controller=scope,
                max_urls=10,
                return_stats=True,
            )

        self.assertEqual(len(discovered), 10)
        self.assertLessEqual(len(engine.calls), 10)
        self.assertTrue(stats["url_cap_reached"])

    def test_crawl_returns_when_wall_clock_cap_is_reached(self):
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        clock = {"now": 0.0}

        def advance_clock(_url):
            clock["now"] = 121.0

        engine = FakeRequestEngine(_html_with_links(50), on_get=advance_clock)

        with patch("core.crawler.time.monotonic", side_effect=lambda: clock["now"]):
            with patch("core.crawler.time.sleep", return_value=None):
                discovered, stats = run_crawler(
                    target,
                    depth=4,
                    request_engine=engine,
                    scope_controller=scope,
                    max_urls=35,
                    return_stats=True,
                )

        self.assertEqual(discovered, ["https://example.com/start"])
        self.assertEqual(len(engine.calls), 1)
        self.assertTrue(stats["crawl_time_cap_reached"])


if __name__ == "__main__":
    unittest.main()
