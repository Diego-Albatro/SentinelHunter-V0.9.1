import unittest
from unittest.mock import patch

from core.crawler import CRAWLER_HEADERS, _fetch_page, run_crawler
from core.request_engine import DEFAULT_BROWSER_HEADERS, RequestEngine
from core.scope import ScopeController


class SequenceRequestEngine:
    timeout = 1
    session = None

    def __init__(self, responses, events=None):
        self.responses = list(responses)
        self.events = events
        self.calls = []

    def get(self, url, headers=None, use_cache=False):
        captured_headers = dict(headers or {})
        self.calls.append({
            "url": url,
            "headers": captured_headers,
            "use_cache": use_cache,
        })

        if self.events is not None:
            self.events.append(("get", url, captured_headers))

        response = dict(self.responses.pop(0))
        response.setdefault("headers", {})
        response.setdefault("body", "")
        response.setdefault("url", url)
        response.setdefault("error", None)
        response.setdefault("elapsed", 0.01)
        return response


class CrawlerRequestBehaviorTests(unittest.TestCase):
    def test_retry_after_controls_rate_limit_retry_delay(self):
        engine = SequenceRequestEngine([
            {"status_code": 429, "headers": {"Retry-After": "3"}},
            {"status_code": 200, "headers": {"Content-Type": "text/html"}, "body": "<html></html>"},
        ])
        sleeps = []

        with patch("core.crawler.time.sleep", side_effect=lambda seconds: sleeps.append(seconds)):
            response, reason = _fetch_page(
                "https://example.com/",
                request_engine=engine,
                max_rate_limit_retries=2,
            )

        self.assertIsNone(reason)
        self.assertEqual(response["status_code"], 200)
        self.assertIn(3.0, sleeps)
        self.assertNotIn(2, sleeps)
        self.assertEqual(len(engine.calls), 2)

    def test_seed_fetch_applies_micro_jitter_before_request(self):
        events = []
        engine = SequenceRequestEngine([
            {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": '<html><body><a href="/account?id=1">Account</a></body></html>',
            }
        ], events=events)
        scope = ScopeController(base_target="https://example.com/", allow_subdomains=True)

        with patch("core.crawler.random.uniform", return_value=0.432):
            with patch("core.crawler.time.sleep", side_effect=lambda seconds: events.append(("sleep", seconds))):
                run_crawler(
                    "https://example.com/",
                    depth=1,
                    request_engine=engine,
                    scope_controller=scope,
                    max_urls=5,
                )

        self.assertGreaterEqual(len(events), 2)
        self.assertEqual(events[0], ("sleep", 0.432))
        self.assertEqual(events[1][0], "get")

    def test_crawler_and_baseline_share_browser_headers(self):
        engine = SequenceRequestEngine([
            {"status_code": 200, "headers": {"Content-Type": "text/html"}, "body": "<html></html>"},
        ])

        with patch("core.crawler.time.sleep", return_value=None):
            _fetch_page("https://example.com/", request_engine=engine)

        request_headers = engine.calls[0]["headers"]
        session_engine = RequestEngine(timeout=1, retries=0, requests_per_second=1)

        for header_name, expected_value in DEFAULT_BROWSER_HEADERS.items():
            self.assertEqual(CRAWLER_HEADERS[header_name], expected_value)
            self.assertEqual(request_headers[header_name], expected_value)
            self.assertEqual(session_engine.session.headers[header_name], expected_value)

    def test_rate_limit_retry_uses_exponential_backoff_with_jitter(self):
        engine = SequenceRequestEngine([
            {"status_code": 429, "headers": {}},
            {"status_code": 429, "headers": {}},
            {"status_code": 200, "headers": {"Content-Type": "text/html"}, "body": "<html></html>"},
        ])
        sleeps = []

        with patch("core.crawler.random.uniform", return_value=0.25):
            with patch("core.crawler.time.sleep", side_effect=lambda seconds: sleeps.append(seconds)):
                response, reason = _fetch_page(
                    "https://example.com/",
                    request_engine=engine,
                    max_rate_limit_retries=2,
                )

        backoff_sleeps = [seconds for seconds in sleeps if seconds != 0.5]
        self.assertIsNone(reason)
        self.assertEqual(response["status_code"], 200)
        self.assertEqual(backoff_sleeps, [1.25, 2.25])
        self.assertEqual(len(engine.calls), 3)


if __name__ == "__main__":
    unittest.main()
