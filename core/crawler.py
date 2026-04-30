# ==========================================
# 🔒 FROZEN FILE — DO NOT MODIFY
# Crawler and request engine are stable.
# Any change must be explicitly approved.
# ==========================================

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, urljoin, urlparse, urldefrag, urlunparse
from bs4 import BeautifulSoup
import re
import random
import time

from core.api_js_discovery import (
    candidate_actionability_metadata as api_candidate_actionability_metadata,
    coerce_response_text,
    extract_api_hint_urls,
    extract_endpoints_from_hydration,
    extract_endpoints_from_js,
    extract_form_discovery,
    extract_script_srcs,
    is_static_asset_url,
    merge_actionability_metadata,
    rank_discovery_candidates,
    select_script_sources_for_endpoint_discovery,
)
from core.logger import log_info
from core.js_param_miner import JSParamMiner
from core.request_engine import DEFAULT_BROWSER_HEADERS


RAW_HREF_RE = re.compile(
    r"<a\b[^>]*\bhref\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s>]+))",
    re.IGNORECASE
)
HTML_HINT_RE = re.compile(r"<(?:a|html|body)\b|href\s*=", re.IGNORECASE)
STATIC_PATH_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".mp3", ".avi", ".mov", ".webm",
    ".pdf", ".zip", ".rar", ".7z", ".css", ".map",
    ".bmp", ".avif", ".wasm"
)
CRAWLER_HEADERS = dict(DEFAULT_BROWSER_HEADERS)
SEED_JITTER_MIN_SECONDS = 0.2
SEED_JITTER_MAX_SECONDS = 0.8
SEED_RETRY_AFTER_MAX_SECONDS = 10.0
SEED_RATE_LIMIT_MAX_RETRIES = 2
IMPORTANT_DISCOVERY_KEYWORDS = (
    "/api",
    "/auth",
    "/login",
    "/checkout",
    "/account",
    "/cart",
    "/admin",
    "/user",
    "/users",
    "/rest",
    "/graphql",
    "swagger",
    "openapi",
)
GARBAGE_PARAM_HINTS = (
    "innerhtml", "outerhtml", "style", "class",
    "onclick", "onload", "fill", "stroke",
    "mousedown", "mousemove", "keyup",
    "data-", "aria-", "js-", "react", "vue"
)
IMPORTANT_PARAMS = (
    "id", "user", "account", "token", "auth",
    "redirect", "url", "next", "return",
    "search", "q", "query", "email",
    "file", "path", "page", "lang"
)
EXTERNAL_JS_FETCH_MAX_PER_PAGE = 3
DEGRADED_EXPANSION_LOW_UNIQUE_THRESHOLD = 8
DEGRADED_EXPANSION_MAX_FETCHES = 4
DEGRADED_EXPANSION_QUEUE_CAP = 12
DEGRADED_EXPANSION_MAX_NEW_URLS = 12
CRAWLER_REQUEST_TIMEOUT_SECONDS = 8
CRAWLER_TIME_CAP_SECONDS = {
    "quick": 30.0,
    "balanced": 60.0,
    "deep": 120.0,
}
DISCOVERY_RECOVERY_MAX_PROBES = 6
KNOWN_SAFE_RECOVERY_PATHS = (
    "/",
    "/sitemap.xml",
    "/robots.txt",
    "/search",
    "/login",
    "/account",
    "/cart",
    "/api",
    "/graphql",
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/swagger-ui",
)


def _extract_html_links(html):
    extracted_links = []
    seen_links = set()
    soup = None

    try:
        soup = BeautifulSoup(html, "html.parser")

        for link in soup.find_all("a", href=True):
            href = str(link.get("href") or "").strip()
            if not href or href in seen_links:
                continue

            seen_links.add(href)
            extracted_links.append(href)
    except Exception:
        soup = None

    for match in RAW_HREF_RE.finditer(html or ""):
        href = next((group for group in match.groups() if group), "")
        href = str(href or "").strip()

        if not href or href in seen_links:
            continue

        seen_links.add(href)
        extracted_links.append(href)

    return extracted_links, soup


def _looks_like_html(content_type, html):
    normalized_content_type = str(content_type or "").lower()
    body = str(html or "")

    if "html" in normalized_content_type:
        return True

    return bool(HTML_HINT_RE.search(body))


def normalize_url(url: str) -> str:
    try:
        normalized = str(url or "").replace("&amp;", "&")

        if normalized.endswith("/") and normalized.count("/") > 3:
            normalized = normalized.rstrip("/")

        return normalized
    except Exception:
        return url


def _canonical_crawl_url(url):
    normalized_url = normalize_url(url)
    clean_url, _ = urldefrag(str(normalized_url or ""))
    parsed = urlparse(clean_url)

    if parsed.path in ("", "/") and not parsed.params and not parsed.query:
        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            "",
            "",
            "",
            ""
        ))

    return urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        parsed.query,
        ""
    ))


def is_actionable_url(url: str) -> bool:
    parsed = urlparse(str(url or ""))
    path = str(parsed.path or "").lower()

    if any(path.endswith(ext) for ext in STATIC_PATH_EXTENSIONS):
        return False

    if path.endswith(".js"):
        return True

    if parsed.query:
        return True

    important_keywords = (
        "/api", "/auth", "/login", "/logout", "/account",
        "/checkout", "/cart", "/admin", "/user", "/users",
        "/profile", "/order", "/orders", "/search", "/contact"
    )

    if any(keyword in path for keyword in important_keywords):
        return True

    if not path or path.endswith("/") or "." not in path.rsplit("/", 1)[-1]:
        return True

    return True


def _url_priority(url):
    parsed = urlparse(str(url or ""))
    path = str(parsed.path or "").lower()
    normalized = str(url or "").lower()

    if parsed.query or "=" in normalized:
        return (0, len(path), len(normalized))

    if any(keyword in path for keyword in IMPORTANT_DISCOVERY_KEYWORDS):
        return (1, len(path), len(normalized))

    if path.endswith(".js"):
        return (3, len(path), len(normalized))

    return (2, len(path), len(normalized))


def _build_param_url(base_url, param_name):
    param = str(param_name or "").strip()
    if not param or "=" in param:
        return None

    parsed = urlparse(str(base_url or ""))
    generated = urlunparse(parsed._replace(query=f"{param}=FUZZ"))
    return _canonical_crawl_url(generated)


def _is_realistic_param_name(param_name):
    param = str(param_name or "").strip().lower()

    if not param:
        return False

    if any(token in param for token in GARBAGE_PARAM_HINTS):
        return False

    if len(param) > 25:
        return False

    if not param.replace("_", "").replace("-", "").isalnum():
        return False

    return True


def _generated_url_priority(url):
    lowered = str(url or "").lower()
    return 0 if any(param in lowered for param in IMPORTANT_PARAMS) else 1


def _looks_like_html_page(url):
    parsed = urlparse(str(url or ""))
    path = str(parsed.path or "")
    tail = path.rsplit("/", 1)[-1]
    return path.endswith("/") or ".html" in path.lower() or "." not in tail


def _dedupe_urls(urls):
    deduped_urls = []
    seen = set()

    for candidate_url in list(urls or []):
        normalized = _canonical_crawl_url(candidate_url)
        if not normalized or normalized in seen:
            continue

        seen.add(normalized)
        deduped_urls.append(normalized)

    return deduped_urls


def _target_path_variants(path):
    normalized_path = str(path or "/").strip() or "/"

    if normalized_path == "/":
        return ["/"]

    trimmed = normalized_path.rstrip("/") or "/"
    variants = [trimmed]

    if trimmed != "/":
        variants.append(f"{trimmed}/")

    return list(dict.fromkeys(variants))


def get_base_domain(netloc: str) -> str:
    parts = str(netloc or "").lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return str(netloc or "")


def _scope_allows_url(url, scope_controller, reference_url=None):
    if scope_controller is None:
        parsed_url = urlparse(str(url or ""))
        parsed_reference = urlparse(str(reference_url or ""))
        return bool(
            parsed_url.scheme in ("http", "https")
            and parsed_url.hostname
            and parsed_reference.hostname
            and parsed_url.hostname == parsed_reference.hostname
        )

    try:
        return bool(scope_controller.in_scope(url))
    except Exception:
        return False


def _script_source_allowed(script_url, page_url, scope_controller):
    parsed_script = urlparse(str(script_url or ""))
    parsed_page = urlparse(str(page_url or ""))

    if parsed_script.scheme and parsed_script.scheme not in ("http", "https"):
        return False

    script_host = (parsed_script.hostname or parsed_script.netloc or "").lower()
    page_host = (parsed_page.hostname or parsed_page.netloc or "").lower()

    if not script_host or script_host == page_host:
        return True

    if _scope_allows_url(script_url, scope_controller):
        return True

    return bool(
        page_host
        and script_host
        and get_base_domain(script_host) == get_base_domain(page_host)
    )


def _is_low_value_static_url(url):
    return is_static_asset_url(url) or str(urlparse(str(url or "")).path or "").lower().endswith(".js")


def _extract_safe_js_urls(js_content, base_url, scope_controller=None):
    return extract_endpoints_from_js(js_content, base_url)


def _extract_hydration_endpoint_urls(html, base_url, scope_controller=None):
    return extract_endpoints_from_hydration(html, base_url)


def _extract_api_hint_urls(text, base_url, scope_controller=None):
    return extract_api_hint_urls(text, base_url)


def _candidate_actionability_metadata(url, source=None, extra_metadata=None):
    return api_candidate_actionability_metadata(url, source=source, extra_metadata=extra_metadata)


def _merge_actionability_metadata(existing, incoming):
    return merge_actionability_metadata(existing, incoming)


def _rank_actionable_candidates(urls, metadata_by_url=None):
    return rank_discovery_candidates(urls, metadata_by_url)


def _filter_actionable_bucket(urls):
    return [
        candidate_url
        for candidate_url in _dedupe_urls(urls)
        if is_actionable_url(candidate_url)
    ]


def _is_important_app_url(url):
    path = (urlparse(str(url or "")).path or "").lower()
    return any(
        keyword in path
        for keyword in (
            "/search",
            "/api",
            "/auth",
            "/login",
            "/signin",
            "/sign-in",
            "/register",
            "/signup",
            "/sign-up",
            "/account",
            "/profile",
            "/my-account",
            "/cart",
            "/checkout",
            "/orders",
        )
    )


def is_high_signal_param(param_name: str) -> bool:
    param = str(param_name or "").strip().lower()
    return param in {
        "id", "user", "user_id", "account", "account_id",
        "order", "cart", "item", "product", "variant",
        "token", "auth", "session", "key",
        "redirect", "url", "next", "return", "dest", "callback",
        "file", "path", "download", "upload",
        "q", "query", "search", "email", "page", "lang"
    }


def is_low_signal_param(param_name: str) -> bool:
    param = str(param_name or "").strip().lower()
    return (
        param.startswith("prehydrate")
        or param in {
            "sortby", "tag", "type"
        }
    )


def _bucket_parameter_urls(urls):
    high_signal_urls = []
    neutral_urls = []
    low_signal_urls = []

    for candidate_url in list(urls or []):
        try:
            param_names = [
                str(name or "").strip().lower()
                for name, _ in parse_qsl(urlparse(str(candidate_url or "")).query, keep_blank_values=True)
                if str(name or "").strip()
            ]
        except Exception:
            param_names = []

        if not param_names:
            neutral_urls.append(candidate_url)
            continue

        if any(is_high_signal_param(param_name) for param_name in param_names):
            high_signal_urls.append(candidate_url)
            continue

        if _is_important_app_url(candidate_url):
            neutral_urls.append(candidate_url)
            continue

        if all(is_low_signal_param(param_name) for param_name in param_names):
            low_signal_urls.append(candidate_url)
            continue

        neutral_urls.append(candidate_url)

    return high_signal_urls, neutral_urls, low_signal_urls


def _build_final_selection(
    explicit_target_url,
    observed_param_urls,
    observed_form_urls,
    observed_html_urls,
    observed_js_endpoints,
    observed_js_script_urls,
    weak_seed_fallback_urls,
    max_urls,
    actionability_metadata_by_url=None
):
    max_final_urls = max(1, int(max_urls or 20))
    target_has_query = bool(urlparse(str(explicit_target_url or "")).query)
    high_signal_param_urls, neutral_param_urls, low_signal_param_urls = _bucket_parameter_urls(observed_param_urls)
    ranked_candidates, _rank_counts = _rank_actionable_candidates(
        list(observed_form_urls or [])
        + list(high_signal_param_urls or [])
        + list(observed_js_endpoints or [])
        + list(neutral_param_urls or [])
        + list(observed_html_urls or [])
        + list(observed_js_script_urls or [])
        + list(low_signal_param_urls or []),
        actionability_metadata_by_url,
    )

    prioritized_urls = [explicit_target_url]
    prioritized_urls += ranked_candidates
    prioritized_urls += list(weak_seed_fallback_urls or [])

    final_urls = []
    seen = set()
    fallback_seen = set(weak_seed_fallback_urls or [])

    for candidate_url in prioritized_urls:
        normalized = _canonical_crawl_url(candidate_url)
        if not normalized or normalized in seen:
            continue

        seen.add(normalized)
        final_urls.append(normalized)

        if len(final_urls) >= max_final_urls:
            break

    reserved_param_count = 0
    if target_has_query:
        reserved_param_urls = []
        for candidate_url in final_urls:
            if candidate_url == explicit_target_url or bool(urlparse(str(candidate_url or "")).query):
                reserved_param_urls.append(candidate_url)
        reserved_param_count = min(3, len(reserved_param_urls))

    retained_fallback_count = sum(1 for candidate_url in final_urls if candidate_url in fallback_seen)
    return final_urls, reserved_param_count, retained_fallback_count


def _build_seed_fallback_urls(original_target):
    parsed = urlparse(str(original_target or ""))
    base = f"{parsed.scheme}://{parsed.netloc}"
    fallback_urls = []
    target_path = (parsed.path or "").rstrip("/")
    if target_path and target_path != "/":
        fallback_urls.append(_canonical_crawl_url(f"{base}{target_path}"))

    if parsed.query:
        fallback_urls.append(_canonical_crawl_url(f"{base}/?{parsed.query}"))

    for path in (
        "/search",
        "/api",
        "/login",
        "/account",
        "/cart",
        "/checkout",
        "/orders",
        "/profile",
    ):
        fallback_urls.append(_canonical_crawl_url(f"{base}{path}"))

    fallback_urls.append(_canonical_crawl_url(base))
    return _dedupe_urls(fallback_urls)


def _origin_base_url(url):
    parsed = urlparse(str(url or ""))
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _same_origin_url(base_url, path):
    base = _origin_base_url(base_url)
    if not base:
        return None
    return _canonical_crawl_url(urljoin(f"{base}/", str(path or "").lstrip("/")))


def _canonical_host_variant_url(base_url):
    parsed = urlparse(str(base_url or ""))
    host = str(parsed.hostname or "").lower()
    if not host:
        return None

    if host.startswith("www."):
        variant_host = host[4:]
    else:
        variant_host = f"www.{host}"

    netloc = variant_host
    if parsed.port:
        netloc = f"{variant_host}:{parsed.port}"

    return _canonical_crawl_url(urlunparse((
        parsed.scheme or "https",
        netloc,
        "",
        "",
        "",
        ""
    )))


def _extract_sitemap_urls(body, base_url, scope_controller=None):
    urls = []
    for match in re.finditer(r"<loc>\s*([^<\s]+)\s*</loc>", str(body or ""), re.IGNORECASE):
        candidate_url = _canonical_crawl_url(urljoin(base_url, match.group(1).strip()))
        if candidate_url and _scope_allows_url(candidate_url, scope_controller, base_url):
            urls.append(candidate_url)
    return _dedupe_urls(urls)


def _extract_robots_urls(body, base_url, scope_controller=None):
    urls = []
    for raw_line in str(body or "").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue

        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue

        if key == "sitemap":
            candidate_url = _canonical_crawl_url(urljoin(base_url, value))
        elif key == "allow" and value.startswith("/"):
            candidate_url = _canonical_crawl_url(urljoin(base_url, value))
        else:
            continue

        if candidate_url and _scope_allows_url(candidate_url, scope_controller, base_url):
            urls.append(candidate_url)

    return _dedupe_urls(urls)


def _classify_discovery_quality(selected_count, requested_cap, degraded_reasons, stats):
    selected_count = max(0, int(selected_count or 0))
    requested_cap = max(1, int(requested_cap or 1))
    degraded_reasons = list(degraded_reasons or [])
    stats = dict(stats or {})

    if selected_count <= 1:
        return "seed_only"

    if degraded_reasons or selected_count < min(requested_cap, 3):
        return "degraded"

    useful_inputs = (
        int(stats.get("parameterized_url_candidates", 0) or 0)
        + int(stats.get("js_endpoint_candidates", 0) or 0)
        + int(stats.get("script_file_candidates", 0) or 0)
    )
    if selected_count >= min(requested_cap, 5) and useful_inputs >= 2:
        return "strong"

    return "normal"


def _to_int(value):
    try:
        return int(value)
    except Exception:
        return None


def _header_value(headers, name):
    expected = str(name or "").strip().lower()

    for key, value in dict(headers or {}).items():
        if str(key or "").strip().lower() == expected:
            return value

    return None


def _parse_retry_after_seconds(value):
    raw_value = str(value or "").strip()

    if not raw_value:
        return None

    try:
        return max(0.0, float(raw_value))
    except ValueError:
        pass

    try:
        retry_at = parsedate_to_datetime(raw_value)
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
    except Exception:
        return None


def _seed_request_jitter_delay():
    return random.uniform(SEED_JITTER_MIN_SECONDS, SEED_JITTER_MAX_SECONDS)


def _seed_retry_delay(response, retry_attempt=1):
    headers = dict((response or {}).get("headers", {}) or {})
    retry_seconds = _parse_retry_after_seconds(_header_value(headers, "Retry-After"))

    if retry_seconds is not None:
        return min(retry_seconds, SEED_RETRY_AFTER_MAX_SECONDS)

    try:
        attempt = max(1, int(retry_attempt or 1))
    except Exception:
        attempt = 1

    base_delay = min(float(attempt), 3.0)
    jitter = random.uniform(0.0, min(1.0, base_delay))
    return min(base_delay + jitter, 4.0)


def _should_retry_seed_response(status_code):
    try:
        return int(status_code) in {429, 503}
    except Exception:
        return False


def _crawl_time_cap_for_depth(depth):
    try:
        normalized_depth = int(depth)
    except Exception:
        normalized_depth = 1

    if normalized_depth <= 1:
        return CRAWLER_TIME_CAP_SECONDS["quick"]
    if normalized_depth <= 2:
        return CRAWLER_TIME_CAP_SECONDS["balanced"]
    return CRAWLER_TIME_CAP_SECONDS["deep"]


def _crawler_effective_timeout(timeout):
    try:
        configured_timeout = float(timeout)
    except Exception:
        configured_timeout = CRAWLER_REQUEST_TIMEOUT_SECONDS

    if configured_timeout <= 0:
        configured_timeout = CRAWLER_REQUEST_TIMEOUT_SECONDS

    return min(configured_timeout, CRAWLER_REQUEST_TIMEOUT_SECONDS)


def _classify_fetch_failure(error_message):
    message = str(error_message or "").lower()

    if not message:
        return "unknown"

    if "connecttimeout" in message or "connect timed out" in message:
        return "connect_timeout"

    if "handshake operation timed out" in message or "tls handshake" in message:
        return "tls_timeout"

    if "read timed out" in message or "read timeout" in message:
        return "read_timeout"

    if "too many redirects" in message or "redirect" in message:
        return "redirect_loop"

    if "ssl" in message or "tls" in message or "certificate" in message:
        return "tls_failure"

    if "timed out" in message or "timeout" in message or "read timed out" in message:
        return "timeout"

    if (
        "name resolution" in message
        or "nodename nor servname provided" in message
        or "failed to establish a new connection" in message
        or "connection refused" in message
        or "dns" in message
        or "max retries exceeded" in message
        or "connection aborted" in message
        or "connection reset" in message
    ):
        return "dns/connect_failure"

    return "unknown"


def _normalize_fetch_response(response, fallback_url):
    if response is None:
        return {
            "status_code": None,
            "headers": {},
            "body": "",
            "url": fallback_url,
            "error": "empty response",
            "elapsed": None
        }

    if hasattr(response, "headers"):
        return {
            "status_code": getattr(response, "status_code", None),
            "headers": dict(getattr(response, "headers", {}) or {}),
            "body": coerce_response_text(response),
            "url": str(getattr(response, "url", fallback_url) or fallback_url),
            "error": None,
            "elapsed": getattr(response, "elapsed", None)
        }

    if isinstance(response, (str, bytes, tuple, list)):
        return {
            "status_code": 200,
            "headers": {},
            "body": coerce_response_text(response),
            "url": fallback_url,
            "error": None,
            "elapsed": None
        }

    return {
        "status_code": response.get("status_code"),
        "headers": dict(response.get("headers", {}) or {}),
        "body": coerce_response_text(response),
        "url": str(response.get("url", fallback_url) or fallback_url),
        "error": response.get("error"),
        "elapsed": response.get("elapsed")
    }


def _fetch_page(
    url,
    request_engine=None,
    session=None,
    timeout=None,
    shared_client=False,
    max_rate_limit_retries=1
):
    effective_timeout = _crawler_effective_timeout(timeout)

    def _perform_request_once():
        started_at = time.perf_counter()

        try:
            if request_engine is not None:
                original_timeout = getattr(request_engine, "timeout", None)
                timeout_changed = False

                try:
                    try:
                        current_timeout = float(original_timeout)
                    except Exception:
                        current_timeout = None

                    if hasattr(request_engine, "timeout") and (
                        current_timeout is None
                        or current_timeout <= 0
                        or current_timeout > effective_timeout
                    ):
                        request_engine.timeout = effective_timeout
                        timeout_changed = True

                    try:
                        response = request_engine.get(
                            url,
                            headers=dict(CRAWLER_HEADERS),
                            use_cache=False
                        )
                    except TypeError:
                        response = request_engine.get(
                            url,
                            headers=dict(CRAWLER_HEADERS)
                        )
                finally:
                    if timeout_changed:
                        request_engine.timeout = original_timeout
            elif session is not None:
                response = session.get(
                    url,
                    timeout=effective_timeout,
                    headers=dict(CRAWLER_HEADERS)
                )
            else:
                response = None
        except Exception as exc:
            normalized = _normalize_fetch_response(None, url)
            normalized["error"] = str(exc)
            time.sleep(0.5)
            fetch_reason = _classify_fetch_failure(exc)
            if fetch_reason in {"connect_timeout", "tls_timeout", "read_timeout", "timeout"}:
                log_info(f"[Crawler] Fetch timed out: {url}")
            return normalized, fetch_reason

        normalized = _normalize_fetch_response(response, url)
        if normalized.get("elapsed") is None:
            normalized["elapsed"] = round(time.perf_counter() - started_at, 3)

        time.sleep(0.5)
        error_text = normalized.get("error")
        body = normalized.get("body", "")

        if error_text and not body and normalized.get("status_code") is None:
            fetch_reason = _classify_fetch_failure(error_text)
            if fetch_reason in {"connect_timeout", "tls_timeout", "read_timeout", "timeout"}:
                log_info(f"[Crawler] Fetch timed out: {url}")
            return normalized, fetch_reason

        return normalized, None

    normalized, fetch_reason = _perform_request_once()

    if fetch_reason is not None:
        return normalized, fetch_reason

    try:
        rate_limit_retries = max(0, int(max_rate_limit_retries or 0))
    except Exception:
        rate_limit_retries = 0

    retry_attempt = 1

    while int(normalized.get("status_code") or 0) == 429 and retry_attempt <= rate_limit_retries:
        retry_delay = _seed_retry_delay(normalized, retry_attempt=retry_attempt)
        retry_after = _parse_retry_after_seconds(
            _header_value(normalized.get("headers", {}), "Retry-After")
        )

        if retry_after is not None:
            log_info(f"[Crawler] Rate limited, honoring Retry-After: {round(retry_delay, 3)}s")
        else:
            log_info(f"[Crawler] Rate limited, retry backoff: {round(retry_delay, 3)}s")

        time.sleep(retry_delay)
        retry_response, retry_reason = _perform_request_once()

        if retry_reason is not None:
            return retry_response, retry_reason

        normalized = retry_response
        retry_attempt += 1

    if int(normalized.get("status_code") or 0) == 429:
        log_info("[Crawler] Still rate limited, skipping URL")
        normalized["body"] = ""
        normalized["error"] = "rate_limited"
        return normalized, "rate_limited"

    if normalized.get("elapsed") is not None:
        log_info(f"[Crawler] Fetch completed in {normalized['elapsed']} seconds")

    return normalized, None


def run_crawler(
    base_url,
    depth,
    session=None,
    request_engine=None,
    scope_controller=None,
    max_urls=10,
    return_stats=False,
    avg_latency=None
):

    try:
        crawl_url_cap = max(1, int(max_urls or 10))
    except Exception:
        crawl_url_cap = 10

    crawl_started_at = time.monotonic()
    crawl_time_cap_seconds = _crawl_time_cap_for_depth(depth)
    url_cap_reached = False
    crawl_time_cap_reached = False

    visited = set()
    explicit_target_url = _canonical_crawl_url(base_url)
    seed_url = explicit_target_url
    queue = [(seed_url, 0)]
    discovered = []
    observed_html_urls = []
    observed_form_urls = []
    observed_js_script_urls = []
    observed_js_endpoints = []
    observed_param_urls = []
    html_pages = 0
    fetch_failures = 0
    non_html_responses = 0
    html_link_candidates = 0
    js_url_candidates = 0
    js_endpoint_candidates = 0
    script_file_candidates = 0
    parameterized_url_candidates = 0
    shared_timeout = getattr(request_engine, "timeout", None)
    weak_seed_detected = False
    weak_seed_fallback_candidates = []
    weak_seed_fallback_urls = []
    processed_script_files = set()
    seed_initial_status_code = None
    seed_retry_failed = False
    seed_no_js_extraction = False
    seed_non_200_html_parsed = False
    seed_fetch_failure_reason = None
    seed_only_fallback = False
    fetched_urls = set()
    duplicate_collapses = 0
    origin_filtered = 0
    script_skip_totals = {
        "missing_src": 0,
        "third_party": 0,
        "out_of_scope": 0,
        "duplicate": 0,
        "invalid_scheme": 0,
    }
    inline_script_sources = []
    js_script_sources = []
    actionability_metadata_by_url = {}
    inline_endpoint_candidates_seen = set()
    hydration_endpoint_candidates_seen = set()
    external_script_files_found_seen = set()
    external_script_files_queued_seen = set()
    external_script_endpoint_candidates_seen = set()
    form_action_candidates_seen = set()
    hidden_field_candidates_seen = set()
    external_script_fetch_attempted = 0
    external_script_fetch_succeeded = 0
    external_script_bytes_analyzed = 0
    external_script_files_skipped = 0

    def crawl_elapsed_seconds():
        return max(0.0, time.monotonic() - crawl_started_at)

    def log_url_cap_once():
        nonlocal url_cap_reached

        if not url_cap_reached:
            url_cap_reached = True
            log_info(f"[Crawler] URL cap reached: {crawl_url_cap}")
        queue.clear()

    def log_time_cap_once():
        nonlocal crawl_time_cap_reached

        if not crawl_time_cap_reached:
            crawl_time_cap_reached = True
            log_info(f"[Crawler] Crawl time cap reached: {round(crawl_elapsed_seconds(), 1)}s")

    def crawl_time_budget_exhausted():
        if crawl_time_cap_seconds <= 0:
            return False

        return crawl_elapsed_seconds() >= crawl_time_cap_seconds

    def crawl_budget_count(include_queue=False):
        if not include_queue:
            return len(discovered)

        queued_urls = {
            candidate_url
            for candidate_url, _queued_depth in queue
            if candidate_url not in visited and candidate_url not in discovered
        }
        return len(discovered) + len(queued_urls)

    def crawl_url_budget_exhausted(include_queue=False):
        return url_cap_reached or crawl_budget_count(include_queue=include_queue) >= crawl_url_cap

    def record_observed_url(bucket, candidate_url, source=None, extra_metadata=None):
        normalized_url = _canonical_crawl_url(candidate_url)
        if not normalized_url:
            return

        if normalized_url not in bucket:
            bucket.append(normalized_url)

        if urlparse(normalized_url).query and normalized_url not in observed_param_urls:
            observed_param_urls.append(normalized_url)

        metadata = _candidate_actionability_metadata(
            normalized_url,
            source=source,
            extra_metadata=extra_metadata,
        )
        actionability_metadata_by_url[normalized_url] = _merge_actionability_metadata(
            actionability_metadata_by_url.get(normalized_url),
            metadata,
        )

    def enqueue_candidate(candidate_url, current_depth, source, reference_url=None):
        nonlocal html_link_candidates
        nonlocal js_url_candidates
        nonlocal js_endpoint_candidates
        nonlocal script_file_candidates
        nonlocal parameterized_url_candidates
        nonlocal duplicate_collapses
        nonlocal origin_filtered

        if crawl_time_budget_exhausted():
            log_time_cap_once()
            return False

        if crawl_url_budget_exhausted(include_queue=True):
            log_url_cap_once()
            return False

        try:
            new_url = urljoin(reference_url or url, candidate_url)
        except Exception:
            return False

        new_url = _canonical_crawl_url(new_url)
        parsed = urlparse(new_url)

        if parsed.scheme not in ["http", "https"]:
            return False

        if not _scope_allows_url(new_url, scope_controller, reference_url or url):
            origin_filtered += 1
            return False

        if new_url in visited:
            duplicate_collapses += 1
            return False

        if any(q[0] == new_url for q in queue):
            duplicate_collapses += 1
            return False

        if crawl_url_budget_exhausted(include_queue=True):
            log_url_cap_once()
            return False

        if source == "html":
            html_link_candidates += 1
        elif source == "js_url":
            js_url_candidates += 1
        elif source == "js_endpoint":
            js_endpoint_candidates += 1
        elif source == "script_file":
            script_file_candidates += 1

        if parsed.query:
            parameterized_url_candidates += 1
            queue.insert(0, (new_url, current_depth + 1))
        else:
            queue.append((new_url, current_depth + 1))

        return new_url

    while queue:
        if crawl_time_budget_exhausted():
            log_time_cap_once()
            break

        url, current_depth = queue.pop(0)
        url = _canonical_crawl_url(url)
        is_seed_page = current_depth == 0 and url == seed_url

        # ----------------------------------
        # Remove URL fragments (#section)
        # ----------------------------------
        url = _canonical_crawl_url(url)

        if url in visited:
            continue

        visited.add(url)

        if url not in discovered:
            discovered.append(url)

        if crawl_url_budget_exhausted() and not is_seed_page:
            log_url_cap_once()
            break

        if current_depth >= depth:
            continue

        # ----------------------------------
        # Request page
        # ----------------------------------
        if is_seed_page and request_engine is not None:
            log_info("[Crawler] Seed fetch using shared HTTP client")

        if is_seed_page:
            seed_jitter_delay = _seed_request_jitter_delay()
            log_info(f"[Crawler] Seed fetch jitter delay: {round(seed_jitter_delay, 3)}s")
            time.sleep(seed_jitter_delay)

        response, fetch_reason = _fetch_page(
            url,
            request_engine=request_engine,
            session=session,
            timeout=shared_timeout,
            shared_client=is_seed_page and request_engine is not None,
            max_rate_limit_retries=SEED_RATE_LIMIT_MAX_RETRIES if is_seed_page else 1
        )
        fetched_urls.add(url)

        if crawl_time_budget_exhausted():
            log_time_cap_once()
            break

        if is_seed_page and not fetch_reason:
            initial_status_code = response.get("status_code")
            seed_initial_status_code = initial_status_code

            if _should_retry_seed_response(initial_status_code):
                log_info(f"[Crawler] {initial_status_code} received, retrying seed fetch once")
                time.sleep(_seed_retry_delay(response))

                retry_response, retry_reason = _fetch_page(
                    url,
                    request_engine=request_engine,
                    session=session,
                    timeout=shared_timeout,
                    shared_client=is_seed_page and request_engine is not None,
                    max_rate_limit_retries=SEED_RATE_LIMIT_MAX_RETRIES
                )

                retry_status_code = retry_response.get("status_code")

                if not retry_reason and not _should_retry_seed_response(retry_status_code):
                    log_info("[Crawler] Retry succeeded")
                    response = retry_response
                    fetch_reason = retry_reason
                else:
                    log_info("[Crawler] Retry failed")
                    seed_retry_failed = True
                    response = retry_response
                    fetch_reason = retry_reason

            final_status_code = response.get("status_code")

            if not fetch_reason and not _should_retry_seed_response(final_status_code) and response.get("body"):
                log_info("[Crawler] Seed fetch succeeded via shared request path")

        if fetch_reason and not response.get("body"):
            fetch_failures += 1
            if is_seed_page:
                seed_fetch_failure_reason = fetch_reason
            if url in discovered:
                discovered.remove(url)
            log_info(f"[Crawler] Fetch failed ({fetch_reason}): {url}")
            continue

        if fetch_reason and response.get("body"):
            log_info(f"[Crawler] Fetch warning ({fetch_reason}); attempting HTML extraction: {url}")

        # ----------------------------------
        # Normalize response structure
        # ----------------------------------
        try:
            content_type = str(response.get("headers", {}).get("Content-Type", "") or "")
            html = str(response.get("body", "") or "")
            status_code = response.get("status_code")
            page_url = _canonical_crawl_url(response.get("url") or url)
        except Exception:
            content_type = ""
            html = ""
            status_code = None
            page_url = url

        if not _looks_like_html(content_type, html):
            non_html_responses += 1
            continue

        html_pages += 1

        if status_code is not None and int(status_code) >= 400:
            log_info(f"[Crawler] HTML response status {status_code} may limit discovery")
            log_info("[Crawler] Parsing HTML body despite non-200 status")
        if is_seed_page and status_code is not None and int(status_code) != 200:
            seed_non_200_html_parsed = True

        # ----------------------------------
        # Parse HTML
        # ----------------------------------
        links, soup = _extract_html_links(html)
        if soup is None and html:
            log_info(f"[Crawler] Parse fallback used after successful fetch: {url}")

        # ----------------------------------
        # HTML link discovery
        # ----------------------------------
        if links:
            log_info(f"[Crawler] Extracted {len(links)} links from HTML")
            if soup is None:
                log_info(f"[Crawler] Raw HTML links extracted: {len(links)}")

        for href in links:
            if crawl_time_budget_exhausted():
                log_time_cap_once()
                break
            if crawl_url_budget_exhausted(include_queue=True):
                log_url_cap_once()
                break
            queued_url = enqueue_candidate(href, current_depth, "html")
            if queued_url:
                record_observed_url(observed_html_urls, queued_url, source="html")

        parsed_forms = []
        if soup is not None:
            try:
                parsed_forms = extract_form_discovery(html, page_url)
            except Exception:
                parsed_forms = []

        for form in parsed_forms:
            if crawl_time_budget_exhausted():
                log_time_cap_once()
                break
            if crawl_url_budget_exhausted(include_queue=True):
                log_url_cap_once()
                break
            action_url = _canonical_crawl_url(form.get("action") or page_url)
            queued_url = enqueue_candidate(action_url, current_depth, "html")
            if queued_url:
                form_action_candidates_seen.add(queued_url)
                for hidden in list(form.get("hidden_fields") or []):
                    hidden_name = str(hidden.get("name") or "").strip()
                    if hidden_name:
                        hidden_field_candidates_seen.add((queued_url, hidden_name))

                record_observed_url(
                    observed_form_urls,
                    queued_url,
                    source="form_action",
                    extra_metadata=form,
                )

        for form in parsed_forms:
            action_url = _canonical_crawl_url(form.get("action") or page_url)
            form_inputs = []
            seen_form_inputs = set()

            for input_name in list(form.get("params") or []) + list(form.get("action_params") or []):
                input_name = str(input_name or "").strip()
                if not input_name or input_name in seen_form_inputs:
                    continue
                seen_form_inputs.add(input_name)
                form_inputs.append(input_name)

            for input_name in form_inputs:
                if crawl_time_budget_exhausted():
                    log_time_cap_once()
                    break
                if crawl_url_budget_exhausted(include_queue=True):
                    log_url_cap_once()
                    break
                if not _is_realistic_param_name(input_name):
                    continue

                generated_url = _build_param_url(action_url, input_name)
                if not generated_url or generated_url in observed_param_urls:
                    continue

                queued_url = enqueue_candidate(generated_url, current_depth, "html")
                if queued_url:
                    record_observed_url(
                        observed_param_urls,
                        queued_url,
                        source="form_action",
                        extra_metadata=form,
                    )

        # ----------------------------------
        # JavaScript endpoint discovery from inline HTML
        # ----------------------------------
        js_urls = _extract_safe_js_urls(html, page_url, scope_controller)

        for js_url in js_urls:
            queued_url = enqueue_candidate(js_url, current_depth, "js_url")
            if queued_url:
                inline_endpoint_candidates_seen.add(queued_url)
                record_observed_url(observed_js_endpoints, queued_url, source="js_endpoint")

        hydration_urls = _extract_hydration_endpoint_urls(html, page_url, scope_controller)
        for hydration_url in hydration_urls:
            if crawl_time_budget_exhausted():
                log_time_cap_once()
                break
            if crawl_url_budget_exhausted(include_queue=True):
                log_url_cap_once()
                break
            queued_url = enqueue_candidate(hydration_url, current_depth, "js_endpoint")
            if queued_url:
                hydration_endpoint_candidates_seen.add(queued_url)
                record_observed_url(observed_js_endpoints, queued_url, source="js_endpoint")

        api_hint_urls = _extract_api_hint_urls(html, page_url, scope_controller)
        for api_hint_url in api_hint_urls:
            if crawl_time_budget_exhausted():
                log_time_cap_once()
                break
            if crawl_url_budget_exhausted(include_queue=True):
                log_url_cap_once()
                break
            queued_url = enqueue_candidate(api_hint_url, current_depth, "js_endpoint")
            if queued_url:
                record_observed_url(observed_js_endpoints, queued_url, source="api_hint")

        # ----------------------------------
        # Inline <script> endpoint extraction
        # ----------------------------------
        scripts = soup.find_all("script") if soup is not None else []
        external_script_tags = [script for script in scripts if script.get("src")]
        inline_script_blocks = [script for script in scripts if not script.get("src")]
        inline_js_extraction_ran = False
        inline_js_endpoint_total = 0

        if scripts:
            log_info(
                f"[Crawler] Script tags found: {len(scripts)} "
                f"(external={len(external_script_tags)} inline={len(inline_script_blocks)})"
            )
        else:
            log_info("[Crawler] No script tags found in HTML; JS extraction skipped")
            if is_seed_page:
                seed_no_js_extraction = True

        for script in inline_script_blocks:

            script_content = script.string or script.get_text("\n", strip=True)

            if not script_content:
                continue

            inline_js_extraction_ran = True
            inline_script_sources.append((page_url, script_content))

            endpoints = _extract_safe_js_urls(script_content, page_url, scope_controller)

            if endpoints:
                log_info(f"[Crawler] JS endpoints discovered: {len(endpoints)}")
                inline_js_endpoint_total += len(endpoints)

            for endpoint in endpoints:
                if crawl_time_budget_exhausted():
                    log_time_cap_once()
                    break
                if crawl_url_budget_exhausted(include_queue=True):
                    log_url_cap_once()
                    break
                queued_url = enqueue_candidate(endpoint, current_depth, "js_endpoint")
                if queued_url:
                    inline_endpoint_candidates_seen.add(queued_url)
                    record_observed_url(observed_js_endpoints, queued_url, source="js_endpoint")

            for api_hint_url in _extract_api_hint_urls(script_content, page_url, scope_controller):
                if crawl_time_budget_exhausted():
                    log_time_cap_once()
                    break
                if crawl_url_budget_exhausted(include_queue=True):
                    log_url_cap_once()
                    break
                queued_url = enqueue_candidate(api_hint_url, current_depth, "js_endpoint")
                if queued_url:
                    record_observed_url(observed_js_endpoints, queued_url, source="api_hint")

        if inline_js_extraction_ran and inline_js_endpoint_total == 0:
            log_info("[Crawler] Inline JS extraction ran but produced 0 endpoints")

        # ----------------------------------
        # JavaScript file discovery
        # ----------------------------------
        script_tags = external_script_tags
        discovered_external_script_urls = extract_script_srcs(html, page_url)
        external_script_files_found_seen.update(discovered_external_script_urls)
        external_script_urls = select_script_sources_for_endpoint_discovery(
            discovered_external_script_urls,
            EXTERNAL_JS_FETCH_MAX_PER_PAGE,
        )
        js_file_fetches_ran = False
        js_file_endpoint_total = 0
        same_origin_script_queue_count = 0
        skipped_script_reasons = {
            "missing_src": 0,
            "third_party": 0,
            "out_of_scope": 0,
            "duplicate": 0,
            "invalid_scheme": 0,
        }

        for js_file_url in external_script_urls:
            if crawl_time_budget_exhausted():
                log_time_cap_once()
                break
            if crawl_url_budget_exhausted(include_queue=True):
                log_url_cap_once()
                break

            parsed_js_file = urlparse(js_file_url)

            if not _scope_allows_url(js_file_url, scope_controller, page_url):
                origin_filtered += 1
                external_script_files_skipped += 1
                continue

            if js_file_url in processed_script_files:
                skipped_script_reasons["duplicate"] += 1
                external_script_files_skipped += 1
                continue

            processed_script_files.add(js_file_url)
            same_origin_script_queue_count += 1
            external_script_files_queued_seen.add(js_file_url)
            script_file_candidates += 1
            record_observed_url(observed_js_script_urls, js_file_url, source="script_file")
            if js_file_url not in visited and not any(q[0] == js_file_url for q in queue):
                if crawl_url_budget_exhausted(include_queue=True):
                    log_url_cap_once()
                    external_script_files_skipped += 1
                    continue
                if parsed_js_file.query:
                    parameterized_url_candidates += 1
                    queue.insert(0, (js_file_url, current_depth + 1))
                else:
                    queue.append((js_file_url, current_depth + 1))
            js_file_fetches_ran = True

            # ----------------------------------
            # Extract hidden endpoints from JS file
            # ----------------------------------
            try:
                external_script_fetch_attempted += 1
                js_response, js_fetch_reason = _fetch_page(
                    js_file_url,
                    request_engine=request_engine,
                    session=session,
                    timeout=shared_timeout
                )
                fetched_urls.add(js_file_url)
            except Exception:
                external_script_files_skipped += 1
                continue

            js_content = coerce_response_text(js_response)
            if js_fetch_reason and not js_content:
                external_script_files_skipped += 1
                continue

            if not js_content:
                external_script_files_skipped += 1
                continue

            external_script_fetch_succeeded += 1
            external_script_bytes_analyzed += len(js_content.encode("utf-8", errors="ignore"))
            js_script_sources.append((page_url, js_file_url, js_content))

            js_endpoints = _extract_safe_js_urls(js_content, page_url, scope_controller)

            if js_endpoints:
                log_info(f"[Crawler] JS endpoints discovered: {len(js_endpoints)}")
                js_file_endpoint_total += len(js_endpoints)

            for endpoint in js_endpoints:
                if crawl_time_budget_exhausted():
                    log_time_cap_once()
                    break
                if crawl_url_budget_exhausted(include_queue=True):
                    log_url_cap_once()
                    break
                queued_url = enqueue_candidate(endpoint, current_depth, "js_endpoint")
                if queued_url:
                    external_script_endpoint_candidates_seen.add(queued_url)
                    record_observed_url(observed_js_endpoints, queued_url, source="js_endpoint")

            for api_hint_url in _extract_api_hint_urls(js_content, page_url, scope_controller):
                if crawl_time_budget_exhausted():
                    log_time_cap_once()
                    break
                if crawl_url_budget_exhausted(include_queue=True):
                    log_url_cap_once()
                    break
                queued_url = enqueue_candidate(api_hint_url, current_depth, "js_endpoint")
                if queued_url:
                    record_observed_url(observed_js_endpoints, queued_url, source="api_hint")

            # ----------------------------------
            # JS Parameter Mining
            # ----------------------------------
            try:
                js_params = JSParamMiner.extract(js_content)

                if js_params:
                    log_info(f"[Crawler] JS parameters discovered: {len(js_params)}")
                    for param in js_params:
                        if crawl_time_budget_exhausted():
                            log_time_cap_once()
                            break
                        if crawl_url_budget_exhausted(include_queue=True):
                            log_url_cap_once()
                            break
                        if not _is_realistic_param_name(param):
                            continue

                        generated_url = _build_param_url(page_url, param)
                        if not generated_url or generated_url in observed_param_urls:
                            continue

                        queued_url = enqueue_candidate(generated_url, current_depth, "js_url")
                        if queued_url:
                            record_observed_url(observed_param_urls, queued_url, source="js_url")
            except Exception:
                pass

        for skip_reason, skip_count in skipped_script_reasons.items():
            script_skip_totals[skip_reason] += skip_count

        if script_tags and not js_file_fetches_ran:
            log_info(
                "[Crawler] External script tags found but no same-origin script files were queued "
                f"(third_party={skipped_script_reasons['third_party']} "
                f"out_of_scope={skipped_script_reasons['out_of_scope']} "
                f"duplicate={skipped_script_reasons['duplicate']} "
                f"missing_src={skipped_script_reasons['missing_src']} "
                f"invalid_scheme={skipped_script_reasons['invalid_scheme']})"
            )
        elif js_file_fetches_ran and js_file_endpoint_total == 0:
            log_info("[Crawler] JS file extraction ran but produced 0 endpoints")

        if is_seed_page:
            weak_seed = False

            if status_code is not None and int(status_code) >= 400:
                weak_seed = True

            if len(links) < 5:
                weak_seed = True

            js_candidates = (
                len(js_urls)
                + len(external_script_tags)
                + inline_js_endpoint_total
                + js_file_endpoint_total
            )

            if js_candidates == 0:
                weak_seed = True

            if weak_seed:
                weak_seed_detected = True
                weak_seed_fallback_candidates = _build_seed_fallback_urls(explicit_target_url)
                log_info("[Crawler] Weak seed detected, expanding with fallback endpoints")
                log_info(f"[Crawler] Weak seed fallback candidates: {len(weak_seed_fallback_candidates)}")

                for fallback_url in weak_seed_fallback_candidates:
                    if crawl_time_budget_exhausted():
                        log_time_cap_once()
                        break
                    if crawl_url_budget_exhausted(include_queue=True):
                        log_url_cap_once()
                        break
                    enqueue_candidate(fallback_url, current_depth, "fallback")

    discovery_limit = max(1, int(max_urls or 10))
    degraded_expansion_triggered = False
    degraded_expansion_reasons = []
    degraded_expansion_urls_added = 0
    degraded_expansion_fetches = 0
    recovery_sources_attempted = []
    recovery_urls_added = 0
    recovery_fetches = 0

    def refresh_observed_buckets():
        nonlocal observed_html_urls
        nonlocal observed_form_urls
        nonlocal observed_js_script_urls
        nonlocal observed_js_endpoints
        nonlocal observed_param_urls
        nonlocal weak_seed_fallback_urls

        observed_html_urls = _filter_actionable_bucket(observed_html_urls)
        observed_form_urls = _filter_actionable_bucket(observed_form_urls)
        observed_js_script_urls = _filter_actionable_bucket(observed_js_script_urls)
        observed_js_endpoints = _filter_actionable_bucket(observed_js_endpoints)
        observed_param_urls = _filter_actionable_bucket(observed_param_urls)
        weak_seed_fallback_urls = _filter_actionable_bucket(weak_seed_fallback_candidates)

    def current_all_observed_urls():
        return _dedupe_urls(
            [explicit_target_url]
            + observed_param_urls
            + observed_form_urls
            + observed_html_urls
            + observed_js_endpoints
            + observed_js_script_urls
        )

    def degraded_expansion_reasons_for(all_observed):
        reasons = []

        if discovery_limit <= 10:
            return []

        has_expansion_sources = bool(
            inline_script_sources
            or js_script_sources
            or weak_seed_fallback_candidates
            or observed_html_urls
            or observed_js_endpoints
        )

        if not has_expansion_sources:
            return []

        if html_link_candidates == 0:
            reasons.append("link_candidates_zero")
        if weak_seed_detected:
            reasons.append("fallback_only")

        low_unique_threshold = min(
            discovery_limit,
            DEGRADED_EXPANSION_LOW_UNIQUE_THRESHOLD
        )
        if len(all_observed) <= low_unique_threshold and len(all_observed) < discovery_limit:
            reasons.append("low_unique_urls")

        if not reasons or len(all_observed) >= discovery_limit:
            return []

        return list(dict.fromkeys(reasons))

    def run_degraded_expansion(expansion_reasons, known_urls):
        nonlocal html_pages
        nonlocal fetch_failures
        nonlocal non_html_responses
        nonlocal html_link_candidates
        nonlocal js_url_candidates
        nonlocal js_endpoint_candidates
        nonlocal script_file_candidates
        nonlocal parameterized_url_candidates
        nonlocal duplicate_collapses
        nonlocal origin_filtered

        known = set(known_urls or [])
        remaining_new_urls = min(
            DEGRADED_EXPANSION_MAX_NEW_URLS,
            max(0, discovery_limit - len(known))
        )
        fetch_budget = min(
            DEGRADED_EXPANSION_MAX_FETCHES,
            max(0, discovery_limit - len(known))
        )

        if remaining_new_urls <= 0:
            return 0, 0

        added_count = 0
        fetch_count = 0

        def add_observed(bucket, candidate_url, source, reference_url):
            nonlocal added_count
            nonlocal html_link_candidates
            nonlocal js_url_candidates
            nonlocal js_endpoint_candidates
            nonlocal script_file_candidates
            nonlocal parameterized_url_candidates
            nonlocal duplicate_collapses
            nonlocal origin_filtered

            if crawl_time_budget_exhausted():
                log_time_cap_once()
                return False

            if added_count >= remaining_new_urls:
                return False

            try:
                normalized_url = _canonical_crawl_url(urljoin(reference_url, candidate_url))
            except Exception:
                return False

            parsed_url = urlparse(str(normalized_url or ""))
            if parsed_url.scheme not in ("http", "https"):
                return False

            if not _scope_allows_url(normalized_url, scope_controller, reference_url):
                origin_filtered += 1
                return False

            if not is_actionable_url(normalized_url):
                return False

            if normalized_url in known:
                duplicate_collapses += 1
                return False

            record_observed_url(bucket, normalized_url, source=source)
            known.add(normalized_url)
            added_count += 1

            if source == "html":
                html_link_candidates += 1
            elif source == "js_url":
                js_url_candidates += 1
            elif source == "js_endpoint":
                js_endpoint_candidates += 1
            elif source == "script_file":
                script_file_candidates += 1

            if parsed_url.query:
                parameterized_url_candidates += 1

            return True

        def add_expansion_queue_item(queue_items, candidate_url):
            if crawl_time_budget_exhausted():
                log_time_cap_once()
                return

            if len(queue_items) >= DEGRADED_EXPANSION_QUEUE_CAP:
                return

            normalized_url = _canonical_crawl_url(candidate_url)
            if not normalized_url or normalized_url in queue_items:
                return

            if normalized_url in fetched_urls:
                return

            if not is_actionable_url(normalized_url):
                return

            if not _scope_allows_url(normalized_url, scope_controller, explicit_target_url):
                return

            queue_items.append(normalized_url)

        for page_url, script_content in inline_script_sources[:DEGRADED_EXPANSION_QUEUE_CAP]:
            for js_url in _extract_safe_js_urls(script_content, page_url, scope_controller):
                add_observed(observed_js_endpoints, js_url, "js_endpoint", page_url)

        for page_url, _js_file_url, js_content in js_script_sources[:DEGRADED_EXPANSION_QUEUE_CAP]:
            for js_url in _extract_safe_js_urls(js_content, page_url, scope_controller):
                add_observed(observed_js_endpoints, js_url, "js_endpoint", page_url)

        expansion_queue = []
        for candidate_url in (
            list(weak_seed_fallback_candidates or [])
            + list(observed_html_urls or [])
            + list(observed_js_endpoints or [])
        ):
            add_expansion_queue_item(expansion_queue, candidate_url)

        for expansion_url in expansion_queue:
            if crawl_time_budget_exhausted():
                log_time_cap_once()
                break

            if added_count >= remaining_new_urls or fetch_count >= fetch_budget:
                break

            try:
                response, fetch_reason = _fetch_page(
                    expansion_url,
                    request_engine=request_engine,
                    session=session,
                    timeout=shared_timeout,
                    max_rate_limit_retries=0
                )
                fetched_urls.add(expansion_url)
                fetch_count += 1
            except Exception:
                fetch_failures += 1
                continue

            if fetch_reason and not response.get("body"):
                fetch_failures += 1
                continue

            try:
                content_type = str(response.get("headers", {}).get("Content-Type", "") or "")
                html = str(response.get("body", "") or "")
                page_url = _canonical_crawl_url(response.get("url") or expansion_url)
            except Exception:
                content_type = ""
                html = ""
                page_url = expansion_url

            if not _looks_like_html(content_type, html):
                non_html_responses += 1
                continue

            html_pages += 1
            links, soup = _extract_html_links(html)

            for href in links:
                add_observed(observed_html_urls, href, "html", page_url)

            scripts = soup.find_all("script") if soup is not None else []
            inline_scripts = [script for script in scripts if not script.get("src")]
            discovered_external_script_urls = extract_script_srcs(html, page_url)
            external_script_files_found_seen.update(discovered_external_script_urls)
            external_script_urls = select_script_sources_for_endpoint_discovery(
                discovered_external_script_urls,
                EXTERNAL_JS_FETCH_MAX_PER_PAGE,
            )

            for script in inline_scripts:
                script_content = script.string or script.get_text("\n", strip=True)
                if not script_content:
                    continue
                for js_url in _extract_safe_js_urls(script_content, page_url, scope_controller):
                    if add_observed(observed_js_endpoints, js_url, "js_endpoint", page_url):
                        inline_endpoint_candidates_seen.add(js_url)
                for api_hint_url in _extract_api_hint_urls(script_content, page_url, scope_controller):
                    add_observed(observed_js_endpoints, api_hint_url, "api_hint", page_url)

            for hydration_url in _extract_hydration_endpoint_urls(html, page_url, scope_controller):
                if add_observed(observed_js_endpoints, hydration_url, "js_endpoint", page_url):
                    hydration_endpoint_candidates_seen.add(hydration_url)

            for script_url in external_script_urls:
                external_script_files_queued_seen.add(script_url)
                add_observed(observed_js_script_urls, script_url, "script_file", page_url)

                if fetch_count >= fetch_budget or script_url in fetched_urls:
                    continue

                try:
                    js_response, js_fetch_reason = _fetch_page(
                        script_url,
                        request_engine=request_engine,
                        session=session,
                        timeout=shared_timeout,
                        max_rate_limit_retries=0
                    )
                    fetched_urls.add(script_url)
                    fetch_count += 1
                except Exception:
                    fetch_failures += 1
                    continue

                js_content = coerce_response_text(js_response)
                if js_fetch_reason and not js_content:
                    fetch_failures += 1
                    continue

                for js_url in _extract_safe_js_urls(js_content, page_url, scope_controller):
                    if add_observed(observed_js_endpoints, js_url, "js_endpoint", page_url):
                        external_script_endpoint_candidates_seen.add(js_url)
                for api_hint_url in _extract_api_hint_urls(js_content, page_url, scope_controller):
                    add_observed(observed_js_endpoints, api_hint_url, "api_hint", page_url)

        return added_count, fetch_count

    refresh_observed_buckets()
    high_signal_param_urls, neutral_param_urls, low_signal_param_urls = _bucket_parameter_urls(observed_param_urls)
    all_observed_urls = current_all_observed_urls()

    def should_attempt_discovery_recovery(observed_urls):
        if crawl_time_cap_reached:
            return False
        if len(observed_urls or []) >= discovery_limit:
            return False
        return bool(
            seed_fetch_failure_reason
            or fetch_failures > 0
            or weak_seed_detected
            or html_link_candidates == 0
            or len(observed_urls or []) <= 1
        )

    def run_discovery_recovery(known_urls):
        nonlocal fetch_failures
        nonlocal recovery_urls_added
        nonlocal recovery_fetches

        known = set(known_urls or [])
        before_count = len(known)

        if len(known) >= discovery_limit:
            return 0

        log_info("[Crawler] Discovery recovery started")

        def mark_source(source_name):
            if source_name not in recovery_sources_attempted:
                recovery_sources_attempted.append(source_name)
                log_info(f"[Crawler] Recovery source attempted: {source_name}")

        def recovery_budget_available():
            return (
                len(known) < discovery_limit
                and recovery_fetches < DISCOVERY_RECOVERY_MAX_PROBES
                and not crawl_time_budget_exhausted()
            )

        def add_recovery_url(candidate_url):
            nonlocal recovery_urls_added

            if len(known) >= discovery_limit:
                return False

            normalized_url = _canonical_crawl_url(candidate_url)
            if not normalized_url or normalized_url in known:
                return False

            if not _scope_allows_url(normalized_url, scope_controller, explicit_target_url):
                return False

            if not is_actionable_url(normalized_url):
                return False

            path = str(urlparse(normalized_url).path or "").lower()
            if any(token in path for token in ("/api", "/graphql", "swagger", "openapi")):
                record_observed_url(observed_js_endpoints, normalized_url, source="api_hint")
            else:
                record_observed_url(observed_html_urls, normalized_url, source="html")

            known.add(normalized_url)
            recovery_urls_added += 1
            return True

        def fetch_recovery(source_name, recovery_url):
            nonlocal fetch_failures
            nonlocal recovery_fetches

            mark_source(source_name)
            if not recovery_budget_available():
                if crawl_time_budget_exhausted():
                    log_time_cap_once()
                return None

            try:
                response, fetch_reason = _fetch_page(
                    recovery_url,
                    request_engine=request_engine,
                    session=session,
                    timeout=shared_timeout,
                    max_rate_limit_retries=0
                )
                fetched_urls.add(recovery_url)
                recovery_fetches += 1
            except Exception:
                fetch_failures += 1
                return None

            if fetch_reason and not response.get("body"):
                fetch_failures += 1
                return None

            return response

        sitemap_url = _same_origin_url(explicit_target_url, "/sitemap.xml")
        if sitemap_url:
            sitemap_response = fetch_recovery("sitemap.xml", sitemap_url)
            if sitemap_response:
                for sitemap_candidate in _extract_sitemap_urls(
                    sitemap_response.get("body", ""),
                    sitemap_url,
                    scope_controller
                ):
                    add_recovery_url(sitemap_candidate)

        robots_url = _same_origin_url(explicit_target_url, "/robots.txt")
        if robots_url and recovery_budget_available():
            robots_response = fetch_recovery("robots.txt", robots_url)
            if robots_response:
                for robots_candidate in _extract_robots_urls(
                    robots_response.get("body", ""),
                    robots_url,
                    scope_controller
                ):
                    add_recovery_url(robots_candidate)

        canonical_variant_url = _canonical_host_variant_url(explicit_target_url)
        if canonical_variant_url and recovery_budget_available():
            canonical_response = fetch_recovery("canonical_host_variant", canonical_variant_url)
            if canonical_response:
                status_code = _to_int(canonical_response.get("status_code"))
                if status_code is not None and 200 <= status_code < 500 and status_code != 404:
                    add_recovery_url(canonical_variant_url)

        if recovery_budget_available():
            mark_source("known_safe_paths")
        for safe_path in KNOWN_SAFE_RECOVERY_PATHS:
            if not recovery_budget_available():
                if crawl_time_budget_exhausted():
                    log_time_cap_once()
                break

            recovery_url = _same_origin_url(explicit_target_url, safe_path)
            if not recovery_url or recovery_url in fetched_urls:
                continue

            response = fetch_recovery("known_safe_paths", recovery_url)
            if not response:
                continue

            status_code = _to_int(response.get("status_code"))
            if status_code is not None and 200 <= status_code < 500 and status_code != 404:
                add_recovery_url(recovery_url)

        added = len(known) - before_count
        log_info(f"[Crawler] Discovery recovery added {added} URLs")
        return added

    if should_attempt_discovery_recovery(all_observed_urls):
        run_discovery_recovery(all_observed_urls)
        refresh_observed_buckets()
        high_signal_param_urls, neutral_param_urls, low_signal_param_urls = _bucket_parameter_urls(observed_param_urls)
        all_observed_urls = current_all_observed_urls()

    degraded_expansion_reasons = (
        []
        if crawl_time_cap_reached
        else degraded_expansion_reasons_for(all_observed_urls)
    )
    if degraded_expansion_reasons:
        degraded_expansion_triggered = True
        before_expansion_count = len(all_observed_urls)
        log_info(
            "[CRAWLER] Degraded discovery expansion triggered: "
            f"reasons={','.join(degraded_expansion_reasons)} "
            f"max_fetches={DEGRADED_EXPANSION_MAX_FETCHES} "
            f"max_new_urls={DEGRADED_EXPANSION_MAX_NEW_URLS}"
        )
        degraded_expansion_urls_added, degraded_expansion_fetches = run_degraded_expansion(
            degraded_expansion_reasons,
            all_observed_urls
        )
        refresh_observed_buckets()
        high_signal_param_urls, neutral_param_urls, low_signal_param_urls = _bucket_parameter_urls(observed_param_urls)
        all_observed_urls = current_all_observed_urls()
        log_info(
            "[CRAWLER] Degraded discovery expansion added "
            f"{len(all_observed_urls) - before_expansion_count} URLs "
            f"(accepted={degraded_expansion_urls_added}, fetches={degraded_expansion_fetches})"
        )

    _ranked_actionable_urls, ranked_actionability_counts = _rank_actionable_candidates(
        all_observed_urls,
        actionability_metadata_by_url,
    )
    api_like_candidate_count = sum(
        1
        for candidate_url in all_observed_urls
        if _candidate_actionability_metadata(
            candidate_url,
            extra_metadata=actionability_metadata_by_url.get(candidate_url),
        ).get("api_like")
    )

    log_info(f"[JS] Inline endpoint candidates discovered: {len(inline_endpoint_candidates_seen)}")
    log_info(f"[JS] Hydration endpoints discovered: {len(hydration_endpoint_candidates_seen)}")
    log_info(f"[JS] External same-origin script files found: {len(external_script_files_found_seen)}")
    log_info(f"[JS] External same-origin script files queued: {len(external_script_files_queued_seen)}")
    log_info(f"[JS] External script fetch attempted: {external_script_fetch_attempted}")
    log_info(f"[JS] External script fetch succeeded: {external_script_fetch_succeeded}")
    log_info(f"[JS] External script bytes analyzed: {external_script_bytes_analyzed}")
    log_info(f"[JS] External script files skipped: {external_script_files_skipped}")
    log_info(
        "[JS] External script endpoint candidates discovered: "
        f"{len(external_script_endpoint_candidates_seen)}"
    )
    log_info(
        f"[Forms] Form actions discovered: {len(form_action_candidates_seen)} | "
        f"hidden fields: {len(hidden_field_candidates_seen)}"
    )
    log_info(f"[API Discovery] API-like candidates discovered: {api_like_candidate_count}")
    log_info(
        "[API Discovery] Ranked actionable candidates: "
        f"high={ranked_actionability_counts.get('high', 0)} "
        f"medium={ranked_actionability_counts.get('medium', 0)} "
        f"low={ranked_actionability_counts.get('low', 0)}"
    )

    log_info(f"[Crawler] Filtered actionable URLs: {len(all_observed_urls)}/{len(_dedupe_urls(discovered))}")
    log_info(
        f"[Crawler] Observed discovery buckets: html={len(observed_html_urls)} "
        f"forms={len(observed_form_urls)} js_files={len(observed_js_script_urls)} "
        f"js_endpoints={len(observed_js_endpoints)} param_urls={len(observed_param_urls)} "
        f"fallback={len(weak_seed_fallback_urls)}"
    )
    log_info(
        f"[Crawler] Parameter URL quality buckets: high={len(high_signal_param_urls)} "
        f"neutral={len(neutral_param_urls)} low={len(low_signal_param_urls)}"
    )

    if explicit_target_url in all_observed_urls or is_actionable_url(explicit_target_url):
        log_info("[Crawler] Preserving explicit target URL in final selection")

    discovered, reserved_param_count, retained_fallback_count = _build_final_selection(
        explicit_target_url,
        observed_param_urls,
        observed_form_urls,
        observed_html_urls,
        observed_js_endpoints,
        observed_js_script_urls,
        weak_seed_fallback_urls if weak_seed_detected else [],
        max_urls,
        actionability_metadata_by_url
    )

    if retained_fallback_count:
        log_info(f"[Crawler] Synthetic fallback URLs retained: {retained_fallback_count}")

    if urlparse(explicit_target_url).query:
        log_info(f"[Crawler] Reserved parameterized target slots: {reserved_param_count}")

    if (
        seed_fetch_failure_reason
        and len(discovered) == 1
        and _canonical_crawl_url(discovered[0]) == seed_url
    ):
        seed_only_fallback = True
        if seed_fetch_failure_reason == "rate_limited":
            log_info("[CRAWLER] DISCOVERY DEGRADED: seed fetch was rate limited; final selection is seed-only")

    if len(discovered) == 0:
        seed_only_fallback = True
        if seed_fetch_failure_reason == "rate_limited":
            log_info("[CRAWLER] DISCOVERY DEGRADED: seed fetch was rate limited; using seed-only fallback")
        else:
            log_info("[Crawler] No URLs discovered, using seed as fallback")
        discovered = [seed_url]

    stats = {
        "visited": len(visited),
        "html_pages": html_pages,
        "link_candidates": html_link_candidates,
        "js_url_candidates": js_url_candidates,
        "js_endpoint_candidates": js_endpoint_candidates,
        "script_file_candidates": script_file_candidates,
        "non_html_responses": non_html_responses,
        "fetch_failures": fetch_failures,
        "parameterized_url_candidates": parameterized_url_candidates,
        "seed_fetch_failed": bool(seed_fetch_failure_reason),
        "seed_fetch_failure_reason": seed_fetch_failure_reason,
        "seed_rate_limited": seed_fetch_failure_reason == "rate_limited",
        "seed_only_fallback": seed_only_fallback,
        "duplicate_collapses": duplicate_collapses + script_skip_totals["duplicate"],
        "origin_filtered": origin_filtered + script_skip_totals["third_party"] + script_skip_totals["out_of_scope"],
        "degraded_expansion_triggered": degraded_expansion_triggered,
        "degraded_expansion_reasons": list(degraded_expansion_reasons),
        "degraded_expansion_urls_added": degraded_expansion_urls_added,
        "degraded_expansion_fetches": degraded_expansion_fetches,
        "recovery_sources_attempted": list(recovery_sources_attempted),
        "recovery_urls_added": int(recovery_urls_added or 0),
        "recovery_fetches": int(recovery_fetches or 0),
        "url_cap_reached": bool(url_cap_reached),
        "crawl_url_cap": crawl_url_cap,
        "crawl_time_cap_reached": bool(crawl_time_cap_reached),
        "crawl_time_cap_seconds": crawl_time_cap_seconds,
        "inline_endpoint_candidates_discovered": len(inline_endpoint_candidates_seen),
        "hydration_endpoint_candidates_discovered": len(hydration_endpoint_candidates_seen),
        "external_same_origin_script_files_found": len(external_script_files_found_seen),
        "external_same_origin_script_files_queued": len(external_script_files_queued_seen),
        "external_script_fetch_attempted": external_script_fetch_attempted,
        "external_script_fetch_succeeded": external_script_fetch_succeeded,
        "external_script_bytes_analyzed": external_script_bytes_analyzed,
        "external_script_files_skipped": external_script_files_skipped,
        "external_script_endpoint_candidates_discovered": len(external_script_endpoint_candidates_seen),
        "form_actions_discovered": len(form_action_candidates_seen),
        "hidden_fields_discovered": len(hidden_field_candidates_seen),
        "api_like_candidates_discovered": api_like_candidate_count,
        "ranked_actionable_candidates": dict(ranked_actionability_counts),
    }

    log_info(f"[Crawler] Crawl finished. URLs collected: {len(discovered)}")
    log_info(
        f"[Crawler] Discovery summary: visited={stats['visited']} "
        f"html_pages={stats['html_pages']} link_candidates={stats['link_candidates']} "
        f"js_url_candidates={stats['js_url_candidates']} js_endpoint_candidates={stats['js_endpoint_candidates']} "
        f"script_file_candidates={stats['script_file_candidates']} non_html={stats['non_html_responses']} "
        f"fetch_failures={stats['fetch_failures']}"
    )
    log_info(f"[Crawler] Parameterized URLs discovered: {stats['parameterized_url_candidates']}")
    if stats["degraded_expansion_triggered"]:
        log_info(
            "[Crawler] Degraded expansion summary: "
            f"added={stats['degraded_expansion_urls_added']} "
            f"fetches={stats['degraded_expansion_fetches']} "
            f"reasons={','.join(stats['degraded_expansion_reasons'])}"
        )

    degraded_reasons = set()
    seed_5xx_detected = seed_initial_status_code is not None and 500 <= int(seed_initial_status_code) <= 599
    if seed_5xx_detected:
        degraded_reasons.add("seed_5xx")
    if seed_retry_failed:
        degraded_reasons.add("retry_failed")
    if seed_fetch_failure_reason:
        degraded_reasons.add("seed_fetch_failed")
    if seed_fetch_failure_reason == "rate_limited":
        degraded_reasons.add("seed_rate_limited")
    if seed_only_fallback:
        degraded_reasons.add("seed_only_fallback")
    if seed_non_200_html_parsed:
        degraded_reasons.add("non_200_seed_html")
    if seed_no_js_extraction and (seed_5xx_detected or seed_non_200_html_parsed or seed_retry_failed):
        degraded_reasons.add("no_js_extraction")
    if weak_seed_detected:
        degraded_reasons.add("fallback_only")
    if degraded_expansion_triggered:
        degraded_reasons.add("degraded_expansion")
    if crawl_time_cap_reached:
        degraded_reasons.add("crawl_time_cap")
    if degraded_reasons and stats["origin_filtered"]:
        degraded_reasons.add("origin_filtering")
    if degraded_reasons and stats["duplicate_collapses"]:
        degraded_reasons.add("duplicate_collapse")
    if stats["parameterized_url_candidates"] == 0 and degraded_reasons:
        degraded_reasons.add("no_parameter_urls")
    if len(discovered) < discovery_limit and degraded_reasons:
        degraded_reasons.add("limited_url_discovery")

    seed_only = len(discovered) <= 1
    if seed_only:
        degraded_reasons.add("seed_only")

    stats["discovered_url_count"] = len(all_observed_urls)
    stats["selected_url_count"] = len(discovered)
    stats["requested_url_cap"] = discovery_limit
    stats["seed_only"] = bool(seed_only)
    stats["discovery_degraded"] = bool(degraded_reasons)
    stats["degraded_reasons"] = sorted(degraded_reasons)
    stats["discovery_degraded_reasons"] = list(stats["degraded_reasons"])
    stats["discovery_quality"] = _classify_discovery_quality(
        len(discovered),
        discovery_limit,
        stats["degraded_reasons"],
        stats
    )
    if stats["discovery_quality"] in ("seed_only", "degraded"):
        stats["coverage_warning"] = (
            "only 1 URL discovered; coverage is seed-only"
            if stats["discovery_quality"] == "seed_only"
            else "discovery degraded; URL coverage is incomplete"
        )
    else:
        stats["coverage_warning"] = ""

    if degraded_reasons:
        log_info("[CRAWLER] DISCOVERY DEGRADED: seed unhealthy or fallback-only crawl limited URL discovery")
        log_info(f"[CRAWLER] DISCOVERY DEGRADED REASONS: {','.join(sorted(degraded_reasons))}")
        if len(discovered) < discovery_limit:
            log_info("[CRAWLER] URL count below cap due to degraded discovery; cap is a maximum, not a guarantee")

    if len(discovered) <= 1:
        log_info("[Crawler] Discovery yielded only the seed URL")

    log_info(
        f"[Crawler] Discovery quality: {stats['discovery_quality']} "
        f"reasons={','.join(stats['degraded_reasons']) if stats['degraded_reasons'] else '-'}"
    )
    log_info(f"[Crawler] Returning {len(discovered)} URLs to scanner")

    if return_stats:
        return discovered, stats

    return discovered
