import unittest
from unittest.mock import patch

from core.crawler import run_crawler
from core.scope import ScopeController


class FakeRequestEngine:
    timeout = 1

    def __init__(self, html):
        self.html = html
        self.session = None

    def get(self, url, headers=None, use_cache=False):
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


if __name__ == "__main__":
    unittest.main()
