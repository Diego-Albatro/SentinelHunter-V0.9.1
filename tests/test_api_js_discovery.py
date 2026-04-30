import unittest
from unittest.mock import patch

from core.api_js_discovery import (
    coerce_response_text,
    extract_endpoints_from_hydration,
    extract_endpoints_from_js,
    extract_form_discovery,
    extract_script_srcs,
    rank_discovery_candidates,
    rank_script_sources_for_endpoint_discovery,
    select_script_sources_for_endpoint_discovery,
)
from core.crawler import run_crawler
from core.scope import ScopeController


class FakeRequestEngine:
    timeout = 1

    def __init__(self, html, js=None):
        self.html = html
        self.js = js or ""
        self.session = None
        self.calls = []

    def get(self, url, headers=None, use_cache=False):
        self.calls.append(url)
        if url.endswith(".js"):
            return {
                "status_code": 200,
                "headers": {"Content-Type": "application/javascript"},
                "body": self.js,
                "url": url,
                "error": None,
                "elapsed": 0.01,
            }

        return {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body": self.html,
            "url": url,
            "error": None,
            "elapsed": 0.01,
        }


class ApiJsDiscoveryTests(unittest.TestCase):
    def test_extract_endpoints_from_js_detects_fetch_axios_ajax_xhr_patterns(self):
        js = """
        fetch("/api/users");
        axios.get("/rest/user/whoami");
        axios.post("/api/Feedbacks");
        $.ajax({ url: "/api/items?id=" });
        xhr.open("GET", "/v1/orders");
        const search = "/search?q=${query}";
        """

        urls = extract_endpoints_from_js(js, "https://example.com/app")

        self.assertIn("https://example.com/api/users", urls)
        self.assertIn("https://example.com/rest/user/whoami", urls)
        self.assertIn("https://example.com/api/Feedbacks", urls)
        self.assertIn("https://example.com/api/items?id=", urls)
        self.assertIn("https://example.com/v1/orders", urls)
        self.assertIn("https://example.com/search?q=", urls)

    def test_extract_endpoints_from_js_detects_juice_shop_style_endpoints(self):
        js = """
        const routes = [
          "/rest/products/search",
          "/rest/user/whoami",
          "/api/Users",
          "/api/BasketItems",
          "/api/Feedbacks"
        ];
        """

        urls = extract_endpoints_from_js(js, "https://shop.local/")

        self.assertIn("https://shop.local/rest/products/search", urls)
        self.assertIn("https://shop.local/rest/user/whoami", urls)
        self.assertIn("https://shop.local/api/Users", urls)
        self.assertIn("https://shop.local/api/BasketItems", urls)
        self.assertIn("https://shop.local/api/Feedbacks", urls)

    def test_extract_endpoints_from_minified_juice_shop_bundle(self):
        js = (
            'x=["/rest/user/whoami","rest/products/search","/rest/basket/",'
            '"/api/Users","api/BasketItems","\\/api\\/Feedbacks","api/Challenges"];'
        )

        urls = extract_endpoints_from_js(js, "http://localhost:3000/")

        self.assertIn("http://localhost:3000/rest/user/whoami", urls)
        self.assertIn("http://localhost:3000/rest/products/search", urls)
        self.assertIn("http://localhost:3000/rest/basket/", urls)
        self.assertIn("http://localhost:3000/api/Users", urls)
        self.assertIn("http://localhost:3000/api/BasketItems", urls)
        self.assertIn("http://localhost:3000/api/Feedbacks", urls)
        self.assertIn("http://localhost:3000/api/Challenges", urls)

    def test_extract_endpoints_from_same_origin_absolute_urls(self):
        js = """
        const good = "http://localhost:3000/rest/products/search";
        const bad = "https://evil.test/api/x";
        """

        urls = extract_endpoints_from_js(js, "http://localhost:3000/")

        self.assertEqual(urls, ["http://localhost:3000/rest/products/search"])

    def test_static_assets_and_maps_still_excluded(self):
        js = """
        const map = "/main.js.map";
        const png = "/assets/logo.png";
        const css = "/assets/app.css";
        const font = "/assets/site.woff";
        const api = "/api/Users";
        """

        urls = extract_endpoints_from_js(js, "http://localhost:3000/")

        self.assertEqual(urls, ["http://localhost:3000/api/Users"])

    def test_coerce_response_text_accepts_common_js_body_shapes(self):
        self.assertEqual(coerce_response_text({"text": "api/Users"}), "api/Users")
        self.assertEqual(coerce_response_text({"content": b"rest/products/search"}), "rest/products/search")
        self.assertEqual(coerce_response_text((200, {}, "api/BasketItems")), "api/BasketItems")

    def test_extract_script_srcs_returns_same_origin_js_only(self):
        html = """
        <script src="/assets/runtime.js"></script>
        <script src="https://example.com/assets/app.js"></script>
        <script src="https://cdn.example.net/vendor.js"></script>
        <script src="/assets/app.css"></script>
        <script src="/assets/app.js.map"></script>
        <img src="/assets/logo.png">
        """

        urls = extract_script_srcs(html, "https://example.com/")

        self.assertEqual(
            urls,
            [
                "https://example.com/assets/runtime.js",
                "https://example.com/assets/app.js",
            ],
        )

    def test_extract_script_srcs_handles_spa_bundles(self):
        html = """
        <script src="runtime.js" type="module"></script>
        <script defer src="/main.js"></script>
        <script src='assets/vendor.js'></script>
        <script src=https://cdn.example.com/evil.js></script>
        """

        urls = extract_script_srcs(html, "http://localhost:3000/")

        self.assertEqual(
            urls,
            [
                "http://localhost:3000/runtime.js",
                "http://localhost:3000/main.js",
                "http://localhost:3000/assets/vendor.js",
            ],
        )

    def test_extract_script_srcs_regex_fallback_handles_unquoted_src(self):
        html = "<not-quite-html><script defer src=main.js></script>"

        urls = extract_script_srcs(html, "http://localhost:3000/")

        self.assertEqual(urls, ["http://localhost:3000/main.js"])

    def test_script_source_ranking_prioritizes_main_before_polyfills(self):
        urls = [
            "http://localhost:3000/polyfills.js",
            "http://localhost:3000/scripts.js",
            "http://localhost:3000/main.js",
        ]

        ranked = rank_script_sources_for_endpoint_discovery(urls)

        self.assertEqual(ranked[0], "http://localhost:3000/main.js")
        self.assertLess(ranked.index("http://localhost:3000/main.js"), ranked.index("http://localhost:3000/polyfills.js"))
        self.assertLess(ranked.index("http://localhost:3000/main.js"), ranked.index("http://localhost:3000/scripts.js"))

    def test_script_source_selection_includes_main_under_limit(self):
        urls = [
            "http://localhost:3000/polyfills.js",
            "http://localhost:3000/scripts.js",
            "http://localhost:3000/main.js",
        ]

        selected = select_script_sources_for_endpoint_discovery(urls, 2)

        self.assertEqual(len(selected), 2)
        self.assertIn("http://localhost:3000/main.js", selected)

    def test_script_source_selection_includes_all_when_under_limit(self):
        urls = [
            "http://localhost:3000/polyfills.js",
            "http://localhost:3000/scripts.js",
            "http://localhost:3000/main.js",
        ]

        selected = select_script_sources_for_endpoint_discovery(urls, 3)

        self.assertEqual(
            set(selected),
            {
                "http://localhost:3000/polyfills.js",
                "http://localhost:3000/scripts.js",
                "http://localhost:3000/main.js",
            },
        )

    def test_hydration_parser_extracts_next_data_and_application_json_paths(self):
        html = """
        <script id="__NEXT_DATA__" type="application/json">
        {"props":{"pageProps":{"endpoint":"/api/products?category=","route":"/account/profile"}}}
        </script>
        <script type="application/json">
        {"apollo":{"url":"/graphql"}}
        </script>
        """

        urls = extract_endpoints_from_hydration(html, "https://example.com/")

        self.assertIn("https://example.com/api/products?category=", urls)
        self.assertIn("https://example.com/account/profile", urls)
        self.assertIn("https://example.com/graphql", urls)

    def test_form_parser_extracts_action_method_and_hidden_fields(self):
        html = """
        <form action="/account/update?return=/profile" method="post">
          <input type="hidden" name="csrf" value="abc123">
          <input name="email" value="">
        </form>
        """

        forms = extract_form_discovery(html, "https://example.com/settings")

        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["action"], "https://example.com/account/update?return=/profile")
        self.assertEqual(forms[0]["method"], "post")
        self.assertIn("email", forms[0]["params"])
        self.assertEqual(forms[0]["hidden_fields"], [{"name": "csrf", "value": "abc123"}])
        self.assertIn("return", forms[0]["action_params"])

    def test_static_and_external_urls_are_excluded(self):
        js = """
        fetch("https://third-party.example/api/users");
        const image = "/assets/logo.png";
        const css = "/assets/site.css";
        const map = "/assets/app.js.map";
        fetch("/api/users");
        """

        urls = extract_endpoints_from_js(js, "https://example.com/app")

        self.assertEqual(urls, ["https://example.com/api/users"])

    def test_ranking_prefers_api_query_form_and_auth_like_urls(self):
        urls = [
            "https://example.com/about",
            "https://example.com/static/app.js",
            "https://example.com/api/users",
            "https://example.com/search?q=",
            {"url": "https://example.com/account/update", "source": "form_action", "params": ["email"]},
        ]

        ranked, counts = rank_discovery_candidates(urls)

        self.assertLess(ranked.index("https://example.com/api/users"), ranked.index("https://example.com/about"))
        self.assertLess(ranked.index("https://example.com/search?q="), ranked.index("https://example.com/about"))
        self.assertLess(ranked.index("https://example.com/account/update"), ranked.index("https://example.com/about"))
        self.assertEqual(counts["low"], 2)

    def test_crawler_integration_respects_max_urls_and_excludes_static_assets(self):
        html = """
        <a href="/plain">Plain</a>
        <script src="/assets/app.js"></script>
        <script src="https://cdn.example.net/vendor.js"></script>
        <script src="/assets/app.js.map"></script>
        <img src="/assets/logo.png">
        """
        js = """
        fetch("/rest/products/search?q=");
        axios.get("/api/Users");
        const css = "/assets/app.css";
        """
        target = "https://example.com/start"
        scope = ScopeController(base_target=target, allow_subdomains=True)
        engine = FakeRequestEngine(html, js=js)

        with patch("core.crawler.time.sleep", return_value=None):
            discovered, stats = run_crawler(
                target,
                depth=1,
                request_engine=engine,
                scope_controller=scope,
                max_urls=5,
                return_stats=True,
            )

        self.assertLessEqual(len(discovered), 5)
        self.assertTrue(any(url.endswith("/api/Users") for url in discovered))
        self.assertFalse(any(url.endswith(".css") or url.endswith(".png") or url.endswith(".map") for url in discovered))
        self.assertEqual(stats["external_same_origin_script_files_queued"], 1)
        self.assertGreaterEqual(stats["external_script_endpoint_candidates_discovered"], 1)


if __name__ == "__main__":
    unittest.main()
