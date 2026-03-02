import time
import threading
import requests
import urllib3

# Optional: silence SSL warnings if verify_ssl=False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class RateLimiter:
    def __init__(self, requests_per_second=5):
        # Prevent division by zero
        if requests_per_second <= 0:
            requests_per_second = 1

        self.delay = 1.0 / requests_per_second
        self.lock = threading.Lock()
        self.last_request_time = 0

    def wait(self):
        with self.lock:
            now = time.time()
            elapsed = now - self.last_request_time

            if elapsed < self.delay:
                time.sleep(self.delay - elapsed)

            self.last_request_time = time.time()


class RequestEngine:

    def __init__(
        self,
        timeout=10,
        retries=2,
        requests_per_second=5,
        proxies=None,
        verify_ssl=False
    ):
        self.session = requests.Session()
        self.timeout = timeout
        self.retries = retries
        self.proxies = proxies
        self.verify_ssl = verify_ssl
        self.rate_limiter = RateLimiter(requests_per_second)

        self.session.headers.update({
            "User-Agent": "SentinelHunter/1.0",
            "Accept": "*/*"
        })

    def send(
        self,
        method,
        url,
        params=None,
        data=None,
        json=None,
        headers=None,
        allow_redirects=True
    ):
        self.rate_limiter.wait()

        attempt = 0

        while attempt <= self.retries:
            start_time = time.time()  # moved inside loop (accurate timing per attempt)

            try:
                response = self.session.request(
                    method=method.upper(),
                    url=url,
                    params=params,
                    data=data,
                    json=json,
                    headers=headers,
                    timeout=self.timeout,
                    proxies=self.proxies,
                    verify=self.verify_ssl,
                    allow_redirects=allow_redirects
                )

                elapsed = round(time.time() - start_time, 3)

                return {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "body": response.text,
                    "elapsed": elapsed,
                    "url": response.url
                }

            except requests.RequestException as e:
                attempt += 1

                if attempt > self.retries:
                    return {
                        "error": str(e),
                        "status_code": None,
                        "headers": {},
                        "body": "",
                        "elapsed": None,
                        "url": url
                    }

    def get(self, url, **kwargs):
        return self.send("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.send("POST", url, **kwargs)

    def set_cookie(self, name, value, domain):
        self.session.cookies.set(name, value, domain=domain)

    def clear_cookies(self):
        self.session.cookies.clear()

    def set_proxy(self, proxy_url):
        self.proxies = {
            "http": proxy_url,
            "https": proxy_url
        }

    def update_headers(self, headers: dict):
        self.session.headers.update(headers)