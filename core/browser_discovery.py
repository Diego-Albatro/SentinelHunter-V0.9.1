import logging
import os
import random
import time
from typing import List
from urllib.parse import urldefrag, urlparse


BROWSER_DISCOVERY_LIMIT = 50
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
})();
"""
LOGGER = logging.getLogger(__name__)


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


def run_browser_discovery(target_url: str, timeout: int = 10) -> List[str]:
    target_url = str(target_url or "").strip()
    if not target_url:
        return []

    timeout_ms = max(1, int(timeout or 10)) * 1000
    collected = []
    seen = set()

    def add_url(candidate_url):
        clean_url, _ = urldefrag(str(candidate_url or "").strip())
        if not clean_url:
            return
        if clean_url in seen:
            return
        if not _same_origin(target_url, clean_url):
            return
        seen.add(clean_url)
        collected.append(clean_url)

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

            page.on("request", lambda request: add_url(request.url))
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

            add_url(page.url)
            _safe_delay(page)
            try:
                for href in page.eval_on_selector_all(
                    "a[href]",
                    "anchors => anchors.map(anchor => anchor.href).filter(Boolean)",
                ):
                    add_url(href)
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

    return collected[:BROWSER_DISCOVERY_LIMIT]
