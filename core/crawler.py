from urllib.parse import urljoin, urlparse, urldefrag
from bs4 import BeautifulSoup
import re

from core.logger import log_info
from core.js_endpoint_extractor import JSEndpointExtractor
from core.js_param_miner import JSParamMiner


def run_crawler(base_url, depth, session, scope_controller, max_urls=10):

    visited = set()
    queue = [(base_url, 0)]
    discovered = []
    html_pages = 0
    fetch_failures = 0
    non_html_responses = 0
    html_link_candidates = 0
    js_url_candidates = 0
    js_endpoint_candidates = 0
    script_file_candidates = 0

    while queue:

        url, current_depth = queue.pop(0)

        # ----------------------------------
        # Remove URL fragments (#section)
        # ----------------------------------
        url, _ = urldefrag(url)

        if len(visited) >= max_urls:
            log_info(f"[Crawler] Max URL limit reached ({max_urls})")
            break

        if url in visited:
            continue

        visited.add(url)

        if url not in discovered:
            discovered.append(url)

        if current_depth >= depth:
            continue

        # ----------------------------------
        # Request page
        # ----------------------------------
        try:
            response = session.get(url)
        except Exception:
            fetch_failures += 1
            continue

        if not response:
            fetch_failures += 1
            continue

        # ----------------------------------
        # Normalize response structure
        # ----------------------------------
        try:
            if hasattr(response, "headers"):
                content_type = response.headers.get("Content-Type", "")
                html = response.text
            else:
                content_type = response.get("headers", {}).get("Content-Type", "")
                html = response.get("body", "")
        except Exception:
            continue

        if "html" not in content_type.lower():
            non_html_responses += 1
            continue

        html_pages += 1

        # ----------------------------------
        # Parse HTML
        # ----------------------------------
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            continue

        # ----------------------------------
        # HTML link discovery
        # ----------------------------------
        links = soup.find_all("a", href=True)

        for link in links:

            href = link.get("href")

            try:
                new_url = urljoin(url, href)
            except Exception:
                continue

            new_url, _ = urldefrag(new_url)
            parsed = urlparse(new_url)

            if parsed.scheme not in ["http", "https"]:
                continue

            try:
                if not scope_controller.in_scope(new_url):
                    continue
            except Exception:
                continue

            if new_url in visited:
                continue

            if not any(q[0] == new_url for q in queue):
                html_link_candidates += 1
                queue.append((new_url, current_depth + 1))

        # ----------------------------------
        # JavaScript endpoint discovery from inline HTML
        # ----------------------------------
        js_urls = re.findall(
            r'["\'](\/[a-zA-Z0-9_\-\/\.]+\?(?:[a-zA-Z0-9_\-]+=)?)',
            html
        )

        for js_url in js_urls:

            try:
                new_url = urljoin(url, js_url)
            except Exception:
                continue

            new_url, _ = urldefrag(new_url)
            parsed = urlparse(new_url)

            if parsed.scheme not in ["http", "https"]:
                continue

            try:
                if not scope_controller.in_scope(new_url):
                    continue
            except Exception:
                continue

            if new_url in visited:
                continue

            if not any(q[0] == new_url for q in queue):
                js_url_candidates += 1
                queue.append((new_url, current_depth + 1))

        # ----------------------------------
        # Inline <script> endpoint extraction
        # ----------------------------------
        scripts = soup.find_all("script")

        for script in scripts:

            if not script.string:
                continue

            try:
                endpoints = JSEndpointExtractor.extract(script.string, url)
            except Exception:
                continue

            if endpoints:
                log_info(f"[Crawler] JS endpoints discovered: {len(endpoints)}")

            for endpoint in endpoints:

                try:
                    endpoint_url = urljoin(url, endpoint)
                except Exception:
                    continue

                endpoint_url, _ = urldefrag(endpoint_url)
                parsed = urlparse(endpoint_url)

                if parsed.scheme not in ["http", "https"]:
                    continue

                try:
                    if not scope_controller.in_scope(endpoint_url):
                        continue
                except Exception:
                    continue

                if endpoint_url in visited:
                    continue

                if not any(q[0] == endpoint_url for q in queue):
                    js_endpoint_candidates += 1
                    queue.append((endpoint_url, current_depth + 1))

        # ----------------------------------
        # JavaScript file discovery
        # ----------------------------------
        script_tags = soup.find_all("script", src=True)

        for script in script_tags:

            src = script.get("src")

            try:
                js_file_url = urljoin(url, src)
            except Exception:
                continue

            js_file_url, _ = urldefrag(js_file_url)
            parsed = urlparse(js_file_url)

            if parsed.scheme not in ["http", "https"]:
                continue

            try:
                if not scope_controller.in_scope(js_file_url):
                    continue
            except Exception:
                continue

            if js_file_url not in visited and not any(q[0] == js_file_url for q in queue):
                script_file_candidates += 1
                queue.append((js_file_url, current_depth + 1))

            # ----------------------------------
            # Extract hidden endpoints from JS file
            # ----------------------------------
            try:
                js_response = session.get(js_file_url)
            except Exception:
                continue

            if not js_response:
                continue

            try:
                if hasattr(js_response, "text"):
                    js_content = js_response.text
                else:
                    js_content = js_response.get("body", "")
            except Exception:
                continue

            try:
                js_endpoints = JSEndpointExtractor.extract(js_content, js_file_url)
            except Exception:
                js_endpoints = []

            if js_endpoints:
                log_info(f"[Crawler] JS endpoints discovered: {len(js_endpoints)}")

            for endpoint in js_endpoints:

                try:
                    endpoint_url = urljoin(js_file_url, endpoint)
                except Exception:
                    continue

                endpoint_url, _ = urldefrag(endpoint_url)
                parsed = urlparse(endpoint_url)

                if parsed.scheme not in ["http", "https"]:
                    continue

                try:
                    if not scope_controller.in_scope(endpoint_url):
                        continue
                except Exception:
                    continue

                if endpoint_url in visited:
                    continue

                if not any(q[0] == endpoint_url for q in queue):
                    js_endpoint_candidates += 1
                    queue.append((endpoint_url, current_depth + 1))

            # ----------------------------------
            # JS Parameter Mining
            # ----------------------------------
            try:
                js_params = JSParamMiner.extract(js_content)

                if js_params:
                    log_info(f"[Crawler] JS parameters discovered: {len(js_params)}")
            except Exception:
                pass

    log_info(f"[Crawler] Crawl finished. URLs collected: {len(discovered)}")
    log_info(
        f"[Crawler] Discovery summary: visited={len(visited)} "
        f"html_pages={html_pages} link_candidates={html_link_candidates} "
        f"js_url_candidates={js_url_candidates} js_endpoint_candidates={js_endpoint_candidates} "
        f"script_file_candidates={script_file_candidates} non_html={non_html_responses} "
        f"fetch_failures={fetch_failures}"
    )

    if len(discovered) <= 1:
        log_info("[Crawler] Discovery yielded only the seed URL")

    return discovered
