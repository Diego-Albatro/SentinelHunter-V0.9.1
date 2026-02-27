import random
import requests
import time

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    "Mozilla/5.0 (X11; Linux x86_64)",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X)"
]


class RequestManager:
    def __init__(self,
                 delay=0,
                 stealth=False,
                 proxy=None,
                 bearer_token=None,
                 custom_headers=None):

        self.session = requests.Session()
        self.delay = delay
        self.stealth = stealth
        self.proxy = proxy
        self.bearer_token = bearer_token
        self.custom_headers = custom_headers or {}

        if proxy:
            self.session.proxies = {
                "http": proxy,
                "https": proxy
            }

    def _prepare_headers(self):
        headers = {}

        # Stealth headers
        if self.stealth:
            headers["User-Agent"] = random.choice(USER_AGENTS)
            headers["Accept"] = "*/*"
            headers["Connection"] = "close"

        # Bearer token
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"

        # Custom headers
        headers.update(self.custom_headers)

        return headers

    def get(self, url, **kwargs):
        if self.delay > 0:
            time.sleep(self.delay)

        headers = self._prepare_headers()
        return self.session.get(
            url,
            headers=headers,
            timeout=15,
            **kwargs
        )

    def post(self, url, **kwargs):
        if self.delay > 0:
            time.sleep(self.delay)

        headers = self._prepare_headers()
        return self.session.post(
            url,
            headers=headers,
            timeout=15,
            **kwargs
        )

    def close(self):
        self.session.close()
