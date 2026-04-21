# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# Crawler and request engine are stable.
# Any change must be explicitly approved.
# ==========================================

import time
import threading
import logging
import hashlib
import requests
import urllib3
from urllib.parse import urlparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


DEFAULT_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8,"
        "application/signed-exchange;v=b3;q=0.7"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "max-age=0",
    "Connection": "keep-alive",
}
DOCUMENT_GET_HEADERS = {
    "Upgrade-Insecure-Requests": "1",
}
REQUEST_JITTER_MIN_SECONDS = 0.03
REQUEST_JITTER_MAX_SECONDS = 0.12
RATE_LIMIT_FALLBACK_BACKOFF_SECONDS = 1.5
RATE_LIMIT_MAX_BACKOFF_SECONDS = 5.0
RATE_LIMIT_RECOVERY_STATUSES = {403, 429, 503}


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
        self.auth_context = {}
        self._rate_limit_recovery_remaining = 0
        self._rate_limit_recovery_next_request_only = False
        self._auth_context_usage_counts = {}
        self._context_cookie_jars = {
            "unauth": requests.cookies.RequestsCookieJar(),
            "user_a": requests.cookies.RequestsCookieJar(),
            "user_b": requests.cookies.RequestsCookieJar()
        }
        self._active_context_name = "unauth"

        self.session.headers.update(dict(DEFAULT_BROWSER_HEADERS))

    def enable_rate_limit_recovery_once(self):
        self._rate_limit_recovery_remaining = max(
            int(getattr(self, "_rate_limit_recovery_remaining", 0) or 0),
            1
        )
        self._rate_limit_recovery_next_request_only = True

    def _clear_one_shot_rate_limit_recovery(self):
        if getattr(self, "_rate_limit_recovery_next_request_only", False):
            self._rate_limit_recovery_remaining = 0
            self._rate_limit_recovery_next_request_only = False

    def _has_header(self, headers, name):
        expected = str(name or "").strip().lower()
        return any(str(key or "").strip().lower() == expected for key in dict(headers or {}))

    def _set_header_if_absent(self, headers, name, value):
        if self._has_header(headers, name) or self._has_header(self.session.headers, name):
            return
        headers[name] = value

    def _document_like_get(self, method, data=None, json=None):
        if str(method or "").upper() != "GET":
            return False
        return data is None and json is None

    def _apply_request_realism_headers(self, method, headers, data=None, json=None):
        headers = dict(headers or {})
        if self._document_like_get(method, data=data, json=json):
            for name, value in DOCUMENT_GET_HEADERS.items():
                self._set_header_if_absent(headers, name, value)
        return headers

    def _bounded_jitter_delay(self, method, url):
        span = REQUEST_JITTER_MAX_SECONDS - REQUEST_JITTER_MIN_SECONDS
        if span <= 0:
            return max(0.0, REQUEST_JITTER_MIN_SECONDS)
        seed = f"{str(method or '').upper()}:{url}".encode("utf-8", errors="ignore")
        bucket = int(hashlib.sha256(seed).hexdigest()[:4], 16) / 0xFFFF
        return REQUEST_JITTER_MIN_SECONDS + (span * bucket)

    def _rate_limit_delay(self, headers):
        retry_after = None
        for key, value in dict(headers or {}).items():
            if str(key or "").strip().lower() == "retry-after":
                retry_after = value
                break

        delay = None
        try:
            if retry_after not in (None, ""):
                delay = float(str(retry_after).strip())
        except Exception:
            delay = None

        if delay is None or delay <= 0:
            delay = RATE_LIMIT_FALLBACK_BACKOFF_SECONDS

        return min(max(0.0, delay), RATE_LIMIT_MAX_BACKOFF_SECONDS)

    def _is_rate_limited_response(self, status_code, headers):
        try:
            status = int(status_code)
        except Exception:
            status = 0

        if status == 429:
            return True

        has_retry_after = any(
            str(key or "").strip().lower() == "retry-after"
            for key in dict(headers or {})
        )
        return status in RATE_LIMIT_RECOVERY_STATUSES and has_retry_after

    def _sync_active_context_cookies_from_session(self):
        context_key = str(getattr(self, "_active_context_name", "unauth") or "unauth")
        jar = requests.cookies.RequestsCookieJar()

        for cookie in self.session.cookies:
            try:
                jar.set(
                    cookie.name,
                    cookie.value,
                    domain=cookie.domain,
                    path=cookie.path
                )
            except Exception:
                continue

        self._context_cookie_jars[context_key] = jar

    def session_cookie_summary(self):
        names = []

        for cookie in self.session.cookies:
            name = str(getattr(cookie, "name", "") or "").strip()
            if name:
                names.append(name)

        return {
            "count": len(names),
            "names": sorted(set(names)),
        }

    def _parse_cookie_header(self, cookie_header):
        cookies = {}

        for part in str(cookie_header or "").split(";"):
            segment = part.strip()
            if not segment or "=" not in segment:
                continue
            name, value = segment.split("=", 1)
            name = str(name or "").strip()
            if name:
                cookies[name] = str(value or "").strip()

        return cookies

    def apply_auth_input(
        self,
        cookies=None,
        cookie_header=None,
        headers=None,
        auth_header=None,
        target=None,
        context_name=None,
    ):
        header_map = dict(headers or {})
        auth_value = str(auth_header or "").strip()
        if auth_value:
            header_map["Authorization"] = auth_value

        if header_map:
            self.update_headers(header_map)

        cookie_map = {}
        if cookie_header:
            cookie_map.update(self._parse_cookie_header(cookie_header))
        if isinstance(cookies, dict):
            cookie_map.update({
                str(name): str(value)
                for name, value in dict(cookies or {}).items()
                if str(name or "").strip()
            })

        loaded = 0
        if cookie_map:
            loaded = self.load_cookies(
                context_name or getattr(self, "_active_context_name", "unauth"),
                cookie_map,
                target=target,
            )
            if loaded:
                self.use_context(context_name or getattr(self, "_active_context_name", "unauth"))

        return self.auth_input_summary()

    def auth_input_summary(self):
        cookie_summary = self.session_cookie_summary()
        header_names = sorted(
            {
                str(name)
                for name in self.session.headers.keys()
                if str(name or "").strip()
            }
        )
        auth_present = any(
            str(name or "").strip().lower() == "authorization"
            for name in header_names
        )

        return {
            "cookies": int(cookie_summary.get("count", 0) or 0),
            "cookie_names": list(cookie_summary.get("names", []) or []),
            "headers": len(header_names),
            "header_names": header_names,
            "auth_present": auth_present,
        }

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
        use_cache=True,
        context=None
    ):
        if context is not None:
            self.use_context(context)
            self.request_context = str(context)

        def _mask_auth_value(value):
            text = str(value or "").strip()
            if not text:
                return "NO AUTH"
            upper_text = text.upper()
            if any(marker.upper() in upper_text for marker in ["YOUR_USER_A_TOKEN", "YOUR_USER_B_TOKEN", "<TOKEN>", "PLACEHOLDER", "REPLACE_ME"]):
                return "PLACEHOLDER AUTH"
            if text.startswith("Bearer "):
                token = text[len("Bearer "):].strip()
                if len(token) <= 10:
                    return "Bearer <masked>"
                return f"Bearer {token[:3]}...<masked>"
            return "<masked>"

        headers = dict(headers or {})
        auth_context = dict(getattr(self, "auth_context", {}) or {})
        session_auth_value = next(
            (
                value for key, value in self.session.headers.items()
                if str(key).strip().lower() == "authorization"
            ),
            None
        )

        if session_auth_value and not auth_context.get("authorization"):
            auth_context["authorization"] = session_auth_value

        if auth_context:
            if "authorization" in auth_context and auth_context["authorization"]:
                if "Authorization" not in headers:
                    headers["Authorization"] = auth_context["authorization"]

            if "headers" in auth_context and isinstance(auth_context["headers"], dict):
                for key, value in auth_context["headers"].items():
                    if key not in headers:
                        headers[key] = value

        cookie_values = {}

        for cookie in self._context_cookie_jars.get(
            getattr(self, "_active_context_name", "unauth"),
            requests.cookies.RequestsCookieJar()
        ):
            name = str(getattr(cookie, "name", "") or "").strip()
            value = str(getattr(cookie, "value", "") or "")
            if name:
                cookie_values[name] = value

        if not cookie_values:
            for cookie in self.session.cookies:
                name = str(getattr(cookie, "name", "") or "").strip()
                value = str(getattr(cookie, "value", "") or "")
                if name:
                    cookie_values[name] = value

        existing_cookie_header = next(
            (
                value for key, value in headers.items()
                if str(key).strip().lower() == "cookie"
            ),
            None
        )

        if cookie_values:
            cookie_header = "; ".join([f"{k}={v}" for k, v in cookie_values.items()])
            if existing_cookie_header:
                headers["Cookie"] = str(existing_cookie_header)
            else:
                headers["Cookie"] = cookie_header
            self.session.headers["Cookie"] = cookie_header
        else:
            if existing_cookie_header:
                headers["Cookie"] = str(existing_cookie_header)
                self.session.headers["Cookie"] = str(existing_cookie_header)
            else:
                headers.pop("Cookie", None)
                self.session.headers.pop("Cookie", None)

        headers = self._apply_request_realism_headers(
            method,
            headers,
            data=data,
            json=json
        )
        rate_limit_recovery_for_request = bool(
            getattr(self, "_rate_limit_recovery_next_request_only", False)
            and int(getattr(self, "_rate_limit_recovery_remaining", 0) or 0) > 0
            and str(method or "").upper() == "GET"
        )
        if getattr(self, "_rate_limit_recovery_next_request_only", False) and not rate_limit_recovery_for_request:
            self._clear_one_shot_rate_limit_recovery()

        try:
            context_label = str(
                getattr(self, "request_context", None)
                or getattr(self, "_active_context_name", "")
                or "unknown"
            ).strip() or "unknown"
            auth_state = (
                "authorization"
                if headers.get("Authorization")
                else (
                    "cookies"
                    if headers.get("Cookie")
                    else "no_auth"
                )
            )
            usage_key = (context_label, auth_state)
            self._auth_context_usage_counts[usage_key] = (
                self._auth_context_usage_counts.get(usage_key, 0) + 1
            )
        except Exception:
            pass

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
            if rate_limit_recovery_for_request:
                self._clear_one_shot_rate_limit_recovery()
            self._notify_response_observer(
                method=method,
                url=url,
                result=cached_result,
                from_cache=True
            )
            return cached_result

        self.rate_limiter.wait()
        jitter_delay = self._bounded_jitter_delay(method, url)
        if jitter_delay > 0:
            time.sleep(jitter_delay)
        attempt = 0

        while attempt <= self.retries:
            start_time = time.time()

            try:
                applied_auth_context = str(
                    getattr(self, "request_context", None)
                    or getattr(self, "_active_context_name", "")
                    or ""
                ).strip()
                applied_auth_value = next(
                    (
                        value for key, value in headers.items()
                        if str(key).strip().lower() == "authorization"
                    ),
                    None
                )
                if applied_auth_value and applied_auth_context.lower() not in {"", "unauth", "unauthenticated"}:
                    logging.getLogger(__name__).debug(
                        "[AUTH CTX] Applied Authorization header for context: %s",
                        applied_auth_context
                    )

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

                try:
                    self._sync_active_context_cookies_from_session()
                except Exception:
                    pass

                result = {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "set_cookie": set_cookie_list,
                    "body": response.text,
                    "elapsed": elapsed,
                    "url": response.url
                }

                if (
                    rate_limit_recovery_for_request
                    and int(getattr(self, "_rate_limit_recovery_remaining", 0) or 0) > 0
                    and self._is_rate_limited_response(response.status_code, response.headers)
                ):
                    self._rate_limit_recovery_remaining -= 1
                    self._rate_limit_recovery_next_request_only = False
                    backoff_delay = self._rate_limit_delay(response.headers)
                    logging.getLogger(__name__).info(
                        "[RateLimit] One-shot recovery after HTTP %s; waiting %.2fs",
                        response.status_code,
                        backoff_delay
                    )
                    time.sleep(backoff_delay)
                    continue

                if rate_limit_recovery_for_request:
                    self._clear_one_shot_rate_limit_recovery()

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
                    if rate_limit_recovery_for_request:
                        self._clear_one_shot_rate_limit_recovery()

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

    def auth_context_usage_summary(self):
        counts = dict(getattr(self, "_auth_context_usage_counts", {}) or {})

        if not counts:
            return "none"

        parts = []

        for (context_label, auth_state), count in sorted(
            counts.items(),
            key=lambda item: (str(item[0][0]), str(item[0][1]))
        ):
            parts.append(f"{context_label}:{auth_state}={count}")

        return ", ".join(parts) if parts else "none"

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

    def load_cookies(self, context_name, cookies, target=None):
        context_key = str(context_name or "default")
        jar = requests.cookies.RequestsCookieJar()

        try:
            parsed = urlparse(str(target or ""))
            default_domain = parsed.hostname or parsed.netloc or None
        except Exception:
            default_domain = None

        if isinstance(cookies, dict):
            cookie_items = [
                {
                    "name": name,
                    "value": value,
                    "domain": default_domain,
                    "path": "/"
                }
                for name, value in dict(cookies or {}).items()
            ]
        elif isinstance(cookies, list):
            cookie_items = list(cookies or [])
        else:
            return 0

        loaded = 0

        for item in cookie_items:
            if not isinstance(item, dict):
                continue

            name = str(item.get("name") or "").strip()
            value = str(item.get("value") or "").strip()
            domain = str(item.get("domain") or default_domain or "").strip() or None
            path = str(item.get("path") or "/").strip() or "/"

            if not name:
                continue

            try:
                if domain:
                    jar.set(name, value, domain=domain, path=path)
                else:
                    jar.set(name, value, path=path)
                loaded += 1
            except Exception:
                continue

        self._context_cookie_jars[context_key] = jar
        return loaded

    def use_context(self, context_name):
        context_key = str(context_name or "default")
        if context_key not in self._context_cookie_jars:
            self._context_cookie_jars[context_key] = requests.cookies.RequestsCookieJar()
        self.clear_cookies()

        for cookie in self._context_cookie_jars.get(context_key, []):
            try:
                self.session.cookies.set(
                    cookie.name,
                    cookie.value,
                    domain=cookie.domain,
                    path=cookie.path
                )
            except Exception:
                continue

        self._active_context_name = context_key

    def set_proxy(self, proxy_url):
        self.proxies = {
            "http": proxy_url,
            "https": proxy_url
        }

    def update_headers(self, headers: dict):
        header_map = dict(headers or {})
        if not header_map:
            return

        auth_context = dict(getattr(self, "auth_context", {}) or {})
        authorization_value = next(
            (
                str(value)
                for key, value in header_map.items()
                if str(key).strip().lower() == "authorization" and str(value or "").strip()
            ),
            ""
        )

        if authorization_value:
            auth_context["authorization"] = authorization_value

        context_headers = dict(auth_context.get("headers", {}) or {})
        for key, value in header_map.items():
            key_text = str(key or "").strip()
            if not key_text or key_text.lower() == "authorization":
                continue
            context_headers[key_text] = str(value or "")

        if context_headers:
            auth_context["headers"] = context_headers

        if auth_context:
            self.auth_context = auth_context

        self.session.headers.update(header_map)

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

        for context_name, cookie_jar in dict(self._context_cookie_jars or {}).items():
            copied_jar = requests.cookies.RequestsCookieJar()

            for cookie in cookie_jar:
                try:
                    copied_jar.set(
                        cookie.name,
                        cookie.value,
                        domain=cookie.domain,
                        path=cookie.path
                    )
                except Exception:
                    continue

            new_engine._context_cookie_jars[context_name] = copied_jar

        new_engine.session.headers.update(dict(self.session.headers))
        new_engine.response_observer = self.response_observer
        new_engine.request_context = self.request_context
        new_engine.auth_context = dict(getattr(self, "auth_context", {}) or {})
        new_engine._active_context_name = self._active_context_name
        return new_engine
