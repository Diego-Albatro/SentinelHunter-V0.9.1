import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import logging

DEFAULT_TIMEOUT = 5


class Crawler:
    def __init__(self, base_url, max_depth=2, session=None, scope_controller=None):
        self.base_url = base_url.rstrip("/")
        self.parsed_base = urlparse(self.base_url)
        self.max_depth = max_depth
        self.session = session or requests.Session()
        self.scope_controller = scope_controller

        self.visited = set()
        self.discovered_urls = set()
        self.parameterized_urls = set()

    def in_scope(self, url):
        # Use ScopeController if provided
        if self.scope_controller:
            return self.scope_controller.in_scope(url)

        parsed = urlparse(url)
        if parsed.netloc != self.parsed_base.netloc:
            return False
        return True

    def extract_parameters(self, url):
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        if query:
            self.parameterized_urls.add(url)

    def crawl(self, url, depth=0):
        if depth > self.max_depth:
            return
        if url in self.visited:
            return
        if not self.in_scope(url):
            return

        self.visited.add(url)

        try:
            response = self.session.get(url, timeout=DEFAULT_TIMEOUT)
        except Exception:
            return

        self.discovered_urls.add(url)
        self.extract_parameters(url)

        if "text/html" not in response.headers.get("Content-Type", ""):
            return

        soup = BeautifulSoup(response.text, "html.parser")

        for link in soup.find_all("a", href=True):
            next_url = urljoin(url, link["href"]).split("#")[0]
            self.crawl(next_url, depth + 1)

        for form in soup.find_all("form"):
            action = form.get("action")
            if action:
                form_url = urljoin(url, action)
                if self.in_scope(form_url):
                    self.parameterized_urls.add(form_url)

    def run(self):
        logging.info(f"Crawling started: {self.base_url}")
        self.crawl(self.base_url, depth=0)
        logging.info(f"Crawling finished: {len(self.discovered_urls)} URLs found")
        return list(self.parameterized_urls)


def run_crawler(base_url, depth=2, session=None, scope_controller=None):
    crawler = Crawler(
        base_url=base_url,
        max_depth=depth,
        session=session,
        scope_controller=scope_controller,
    )
    return crawler.run()