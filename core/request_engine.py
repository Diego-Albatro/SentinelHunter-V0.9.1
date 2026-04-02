import time
import threading
import requests
import urllib3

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
        self._response_cache = {}
        self.response_observer = None
        self.request_context = None

        self.session.headers.update({
            "User-Agent": "SentinelHunter/1.0",
            "Accept": "*/*"
        })

    def _build_cache_key(
        self,
        method,
        url,
        params=None,
        data=None,
        json=None,
        headers=None,
        allow_redirects=True
    ):
        session_header_state = tuple(sorted((str(k), str(v)) for k, v in self.session.headers.items()))
        cookie_state = tuple(sorted(
            (str(c.name), str(c.value), str(c.domain))
            for c in self.session.cookies
        ))

        return (
            method.upper(),
            url,
            str(params),
            str(data),
            str(json),
            str(headers),
            allow_redirects,
            session_header_state,
            cookie_state,
        )

    def send(
        self,
        method,
        url,
        params=None,
        data=None,
        json=None,
        headers=None,
        allow_redirects=True,
        use_cache=True
    ):
        cache_key = self._build_cache_key(
            method=method,
            url=url,
            params=params,
            data=data,
            json=json,
            headers=headers,
            allow_redirects=allow_redirects
        )

        if use_cache and cache_key in self._response_cache:
            cached_result = self._response_cache[cache_key]
            self._notify_response_observer(
                method=method,
                url=url,
                result=cached_result,
                from_cache=True
            )
            return cached_result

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

                if use_cache:
                    self._response_cache[cache_key] = result

                self._notify_response_observer(
                    method=method,
                    url=url,
                    result=result,
                    from_cache=False
                )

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

                    if use_cache:
                        self._response_cache[cache_key] = result

                    self._notify_response_observer(
                        method=method,
                        url=url,
                        result=result,
                        from_cache=False
                    )

                    return result

    def _notify_response_observer(self, method, url, result, from_cache=False):
        observer = getattr(self, "response_observer", None)

        if observer is None:
            return

        try:
            observer(
                method=method,
                url=url,
                response=dict(result or {}),
                context=getattr(self, "request_context", None),
                from_cache=from_cache
            )
        except Exception:
            return

    # ---------------------------------------------------------
    # Convenience HTTP methods
    # ---------------------------------------------------------

    def get(self, url, **kwargs):
        return self.send("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.send("POST", url, **kwargs)

    # ---------------------------------------------------------
    # Cookie / proxy helpers
    # ---------------------------------------------------------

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

    # ---------------------------------------------------------
    # Engine cloning
    # ---------------------------------------------------------

    def clone(self):
        new_engine = RequestEngine(
            timeout=self.timeout,
            retries=self.retries,
            requests_per_second=self.requests_per_second,
            verify_ssl=self.verify_ssl
        )

        for cookie in self.session.cookies:
            new_engine.session.cookies.set(
                cookie.name,
                cookie.value,
                domain=cookie.domain
            )

        new_engine.session.headers.update(dict(self.session.headers))
        new_engine.response_observer = self.response_observer
        new_engine.request_context = self.request_context
        return new_engine
