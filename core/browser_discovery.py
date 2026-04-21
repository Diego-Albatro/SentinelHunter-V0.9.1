import logging
import os
import random
import re
import time
from typing import List
from urllib.parse import urldefrag, urljoin, urlparse
from urllib.request import urlopen


BROWSER_DISCOVERY_LIMIT = 50
MAX_JS_FILES = 10
MAX_JS_SIZE_BYTES = 1_000_000
EXTRA_WAIT_MS = 2000
ALLOWED_RUNTIME_RESOURCE_TYPES = {
    "",
    "document",
    "fetch",
    "script",
    "xhr",
}
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)
DEFAULT_VIEWPORT = {"width": 1366, "height": 768}
DEFAULT_LOCALE = "en-US"
DEFAULT_TIMEZONE = "America/New_York"
HEADFUL_ENV_VAR = "SENTINELHUNTER_BROWSER_DISCOVERY_HEADFUL"
JITTER_MIN_SECONDS = 0.12
JITTER_MAX_SECONDS = 0.35
BROWSER_LAUNCH_ARGS = [
    "--disable-blink-features=AutomationControlled",
    "--disable-infobars",
    "--no-default-browser-check",
    "--no-first-run",
]
STEALTH_INIT_SCRIPT = """
(() => {
  const defineGetter = (prototype, property, getter) => {
    try {
      Object.defineProperty(prototype, property, {
        get: getter,
        configurable: true
      });
    } catch (_) {}
  };

  defineGetter(Navigator.prototype, "webdriver", () => undefined);
  defineGetter(Navigator.prototype, "languages", () => ["en-US", "en"]);
  defineGetter(Navigator.prototype, "plugins", () => [1, 2, 3, 4, 5]);

  try {
    if (!window.chrome) {
      Object.defineProperty(window, "chrome", {
        value: { runtime: {} },
        configurable: true
      });
    }
  } catch (_) {}

  try {
    if (!Array.isArray(window.__sh_urls)) {
      window.__sh_urls = [];
    }

    const recordUrl = (value) => {
      try {
        if (value) {
          window.__sh_urls.push(String(value));
        }
      } catch (_) {}
    };

    if (!window.__sh_fetch_wrapped && typeof window.fetch === "function") {
      const originalFetch = window.fetch;
      Object.defineProperty(window, "__sh_fetch_wrapped", {
        value: true,
        configurable: true
      });
      window.fetch = function(input, init) {
        try {
          const url = (typeof input === "string")
            ? input
            : (input && input.url ? input.url : input);
          recordUrl(url);
        } catch (_) {}
        return originalFetch.apply(this, arguments);
      };
    }

    if (!window.__sh_xhr_open_wrapped && window.XMLHttpRequest) {
      const originalOpen = window.XMLHttpRequest.prototype.open;
      Object.defineProperty(window, "__sh_xhr_open_wrapped", {
        value: true,
        configurable: true
      });
      window.XMLHttpRequest.prototype.open = function(method, url) {
        try {
          recordUrl(url);
        } catch (_) {}
        return originalOpen.apply(this, arguments);
      };
    }
  } catch (_) {}
})();
"""
LOGGER = logging.getLogger(__name__)
PERFORMANCE_URL_SCRIPT = """
() => {
  try {
    const entries = performance.getEntriesByType("resource") || [];
    return entries.map((entry) => ({
      name: entry && entry.name,
      initiatorType: entry && entry.initiatorType
    })).filter((entry) => entry.name);
  } catch (_) {
    return [];
  }
}
"""
INJECTED_URL_SCRIPT = """
() => {
  try {
    return Array.isArray(window.__sh_urls) ? window.__sh_urls.slice(0, 200) : [];
  } catch (_) {
    return [];
  }
}
"""
INLINE_SCRIPT_PATTERN = re.compile(
    r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)
URL_LIKE_PATTERN = re.compile(
    r"https?://[^\s\"'`<>()]+|/(?:api|graphql|v[0-9]+|data)[^\s\"'`<>()]*",
    re.IGNORECASE,
)


def _same_origin(target_url, candidate_url):
    target = urlparse(str(target_url or ""))
    candidate = urlparse(str(candidate_url or ""))
    return (
        target.scheme in {"http", "https"}
        and candidate.scheme in {"http", "https"}
        and target.scheme.lower() == candidate.scheme.lower()
        and target.netloc.lower() == candidate.netloc.lower()
    )


def _headful_enabled():
    return str(os.environ.get(HEADFUL_ENV_VAR, "")).strip().lower() in {
        "1",
        "true",
        "yes",
        "y",
    }


def _jitter_seconds():
    return random.uniform(JITTER_MIN_SECONDS, JITTER_MAX_SECONDS)


def _safe_delay(page=None):
    delay_ms = int(_jitter_seconds() * 1000)
    if page is not None:
        try:
            page.wait_for_timeout(delay_ms)
            return
        except Exception:
            pass
    time.sleep(delay_ms / 1000)


def _fixed_delay(page, milliseconds):
    delay_ms = max(0, min(int(milliseconds or 0), EXTRA_WAIT_MS))
    if delay_ms <= 0:
        return
    if page is not None:
        try:
            page.wait_for_timeout(delay_ms)
            return
        except Exception:
            pass
    time.sleep(delay_ms / 1000)


def _new_stealth_context(browser):
    options = {
        "service_workers": "block",
        "user_agent": DEFAULT_USER_AGENT,
        "viewport": DEFAULT_VIEWPORT,
        "locale": DEFAULT_LOCALE,
        "timezone_id": DEFAULT_TIMEZONE,
        "color_scheme": "light",
        "reduced_motion": "no-preference",
        "extra_http_headers": {
            "Accept-Language": "en-US,en;q=0.9",
        },
    }
    try:
        return browser.new_context(**options)
    except Exception as exc:
        LOGGER.warning("Browser discovery stealth context fallback: %s", exc)
        return browser.new_context(service_workers="block")


def _resource_type(value):
    try:
        return str(value.resource_type or "").strip().lower()
    except Exception:
        return ""


def _response_resource_type(response):
    try:
        return _resource_type(response.request)
    except Exception:
        return ""


def _allowed_runtime_resource(resource_type):
    return str(resource_type or "").strip().lower() in ALLOWED_RUNTIME_RESOURCE_TYPES


def _performance_resource_type(entry):
    try:
        initiator_type = str(entry.get("initiatorType") or "").strip().lower()
    except Exception:
        initiator_type = ""

    if initiator_type == "xmlhttprequest":
        return "xhr"
    if initiator_type in {"frame", "iframe"}:
        return "document"
    return initiator_type


def _script_url_candidates(text):
    normalized_text = str(text or "").replace("\\/", "/")
    for match in URL_LIKE_PATTERN.finditer(normalized_text):
        candidate = match.group(0).strip().rstrip(".,;")
        if candidate:
            yield candidate


def _read_js_file(js_url):
    try:
        with urlopen(js_url, timeout=5) as response:
            final_url = str(getattr(response, "url", "") or response.geturl() or js_url)
            if not _same_origin(js_url, final_url):
                return ""
            payload = response.read(MAX_JS_SIZE_BYTES + 1)
            if len(payload) > MAX_JS_SIZE_BYTES:
                return ""
            return payload.decode("utf-8", errors="replace")
    except Exception:
        return ""


def run_browser_discovery(target_url: str, timeout: int = 10) -> List[str]:
    target_url = str(target_url or "").strip()
    if not target_url:
        return []

    timeout_ms = max(1, int(timeout or 10)) * 1000
    collected = []
    seen = set()
    source_counts = {
        "runtime": 0,
        "inline": 0,
        "js": 0,
        "perf": 0,
    }

    def add_url(candidate_url, resource_type="", source=None, base_url=None):
        if not _allowed_runtime_resource(resource_type):
            return False
        candidate = str(candidate_url or "").strip()
        if not candidate:
            return False
        clean_url, _ = urldefrag(urljoin(str(base_url or target_url), candidate))
        if not clean_url:
            return False
        if not _same_origin(target_url, clean_url):
            return False
        if source in source_counts:
            source_counts[source] += 1
        if clean_url in seen:
            return False
        seen.add(clean_url)
        collected.append(clean_url)
        return True

    def add_request_url(request):
        add_url(getattr(request, "url", ""), _resource_type(request), source="runtime")

    def add_response_url(response):
        add_url(getattr(response, "url", ""), _response_resource_type(response), source="runtime")

    def add_frame_urls(current_page):
        try:
            for frame in current_page.frames:
                add_url(getattr(frame, "url", ""), "document")
        except Exception as exc:
            LOGGER.warning("Browser discovery frame extraction warning: %s", exc)

    def harvest_runtime_collections(current_page):
        try:
            base_url = getattr(current_page, "url", "") or target_url
            for item in current_page.evaluate(PERFORMANCE_URL_SCRIPT):
                resource_type = _performance_resource_type(item if isinstance(item, dict) else {})
                if not _allowed_runtime_resource(resource_type):
                    resource_type = ""
                add_url(
                    item.get("name") if isinstance(item, dict) else "",
                    resource_type,
                    source="perf",
                    base_url=base_url,
                )
        except Exception as exc:
            LOGGER.warning("Browser discovery performance extraction warning: %s", exc)

        try:
            base_url = getattr(current_page, "url", "") or target_url
            for captured_url in current_page.evaluate(INJECTED_URL_SCRIPT):
                add_url(
                    captured_url,
                    source="runtime",
                    base_url=base_url,
                )
        except Exception as exc:
            LOGGER.warning("Browser discovery runtime URL extraction warning: %s", exc)

    def harvest_inline_script_urls(current_page):
        try:
            base_url = getattr(current_page, "url", "") or target_url
            html = current_page.content()
            for script_body in INLINE_SCRIPT_PATTERN.findall(html or ""):
                for candidate in _script_url_candidates(script_body):
                    add_url(candidate, source="inline", base_url=base_url)
        except Exception as exc:
            LOGGER.warning("Browser discovery inline script extraction warning: %s", exc)

    def harvest_same_origin_js_urls(current_page):
        try:
            base_url = getattr(current_page, "url", "") or target_url
            script_sources = current_page.eval_on_selector_all(
                "script[src]",
                "scripts => scripts.map(script => script.src).filter(Boolean)",
            )
        except Exception as exc:
            LOGGER.warning("Browser discovery script source extraction warning: %s", exc)
            return

        fetched = 0
        seen_scripts = set()
        for script_src in script_sources:
            if fetched >= MAX_JS_FILES:
                break
            script_url, _ = urldefrag(urljoin(str(base_url), str(script_src or "").strip()))
            if not script_url or script_url in seen_scripts:
                continue
            seen_scripts.add(script_url)
            if not _same_origin(target_url, script_url):
                continue
            fetched += 1
            script_text = _read_js_file(script_url)
            if not script_text:
                continue
            for candidate in _script_url_candidates(script_text):
                add_url(candidate, source="js", base_url=script_url)

    try:
        from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        LOGGER.warning("Browser discovery unavailable: %s", exc)
        return []

    browser = None
    context = None
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=not _headful_enabled(),
                args=BROWSER_LAUNCH_ARGS,
            )
            context = _new_stealth_context(browser)
            page = context.new_page()
            try:
                page.add_init_script(STEALTH_INIT_SCRIPT)
            except Exception as exc:
                LOGGER.warning("Browser discovery stealth init skipped: %s", exc)

            page.on("request", add_request_url)
            page.on("response", add_response_url)
            _safe_delay()
            try:
                page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
            except PlaywrightTimeoutError:
                pass
            except Exception as exc:
                LOGGER.warning("Browser discovery navigation warning: %s", exc)
            _safe_delay(page)
            try:
                page.wait_for_load_state("networkidle", timeout=timeout_ms)
            except PlaywrightTimeoutError:
                pass
            except Exception as exc:
                LOGGER.warning("Browser discovery network-idle warning: %s", exc)

            _fixed_delay(page, EXTRA_WAIT_MS)
            harvest_runtime_collections(page)
            harvest_inline_script_urls(page)
            harvest_same_origin_js_urls(page)
            add_url(page.url, "document")
            add_frame_urls(page)
            try:
                for href in page.eval_on_selector_all(
                    "a[href]",
                    "anchors => anchors.map(anchor => anchor.href).filter(Boolean)",
                ):
                    add_url(href, base_url=page.url)
            except Exception as exc:
                LOGGER.warning("Browser discovery anchor extraction warning: %s", exc)
    except Exception as exc:
        LOGGER.warning("Browser discovery skipped: %s", exc)
    finally:
        if context is not None:
            try:
                context.close()
            except Exception:
                pass
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass

    LOGGER.info(
        "[BrowserDiscovery] aggressive_counts: runtime=%s inline=%s js=%s perf=%s total=%s",
        source_counts["runtime"],
        source_counts["inline"],
        source_counts["js"],
        source_counts["perf"],
        min(len(collected), BROWSER_DISCOVERY_LIMIT),
    )
    return collected[:BROWSER_DISCOVERY_LIMIT]
