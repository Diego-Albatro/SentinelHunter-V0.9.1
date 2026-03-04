import time
import threading
import requests
import urllib3

# Optional: silence SSL warnings if verify_ssl=False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class RateLimiter:
    def __init__(self, requests_per_second=5):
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
            return None


class RequestEngine:

    def __init__(
        self,
        timeout=10,
        retries=2,
        requests_per_second=20,
        proxies=None,
        verify_ssl=False
    ):
        self.session = requests.Session()
        self.timeout = timeout
        self.retries = retries
        self.proxies = proxies
        self.verify_ssl = verify_ssl
        self.requests_per_second = requests_per_second
        self.rate_limiter = RateLimiter(requests_per_second)

        # 🔥 NEW: Global in-memory response cache
        self._response_cache = {}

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

        # 🔥 NEW: Cache key generation (safe + deterministic)
        cache_key = (
            method.upper(),
            url,
            str(params),
            str(data),
            str(json),
            str(headers),
            allow_redirects
        )

        # 🔥 NEW: Return cached response if exists
        if cache_key in self._response_cache:
            return self._response_cache[cache_key]

        self.rate_limiter.wait()

        attempt = 0

        while attempt <= self.retries:
            start_time = time.time()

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

                # Preserve multi Set-Cookie headers reliably
                set_cookie_list = []
                try:
                    raw_obj = getattr(response, "raw", None)
                    rh = getattr(raw_obj, "headers", None) if raw_obj is not None else None
                    if rh is not None:
                        if hasattr(rh, "get_all"):
                            set_cookie_list = rh.get_all("Set-Cookie") or []
                        elif hasattr(rh, "getlist"):
                            set_cookie_list = rh.getlist("Set-Cookie") or []
                except Exception:
                    set_cookie_list = []

                result = {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "set_cookie": set_cookie_list,
                    "body": response.text,
                    "elapsed": elapsed,
                    "url": response.url
                }

                # 🔥 NEW: Store in cache
                self._response_cache[cache_key] = result

                return result

            except requests.RequestException as e:
                attempt += 1

                if attempt > self.retries:
                    result = {
                        "error": str(e),
                        "status_code": None,
                        "headers": {},
                        "set_cookie": [],
                        "body": "",
                        "elapsed": None,
                        "url": url
                    }

                    # 🔥 NEW: Cache failed result too (prevents retry storms)
                    self._response_cache[cache_key] = result

                    return result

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

    def clone(self):
        new_engine = RequestEngine(
            timeout=self.timeout,
            retries=self.retries,
            requests_per_second=self.requests_per_second,
            verify_ssl=self.verify_ssl
        )

        # Copy cookies
        for cookie in self.session.cookies:
            new_engine.session.cookies.set(
                cookie.name,
                cookie.value,
                domain=cookie.domain
            )

        return new_engine