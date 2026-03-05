from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

from core.logger import log_info


def run_crawler(base_url, depth, session, scope_controller, max_urls=100):
    """
    Safe crawler with URL limit protection.

    Existing logic preserved.
    Additions:
    - max_urls guard (prevents infinite crawl)
    - safer dedup handling
    """

    visited = set()
    queue = [(base_url, 0)]
    discovered = []

    while queue:

        url, current_depth = queue.pop(0)

        # ----------------------------------
        # NEW: Global crawl budget
        # ----------------------------------
        if len(visited) >= max_urls:
            log_info(f"[Crawler] Max URL limit reached ({max_urls})")
            break

        if url in visited:
            continue

        visited.add(url)
        discovered.append(url)

        # ----------------------------------
        # Depth guard (existing behavior)
        # ----------------------------------
        if current_depth >= depth:
            continue

        try:
            response = session.get(url)

        except Exception:
            continue

        if not response:
            continue

        html = response.text

        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            continue

        links = soup.find_all("a", href=True)

        for link in links:

            href = link.get("href")

            try:
                new_url = urljoin(base_url, href)
            except Exception:
                continue

            parsed = urlparse(new_url)

            # ----------------------------------
            # Skip non HTTP(S)
            # ----------------------------------
            if parsed.scheme not in ["http", "https"]:
                continue

            # ----------------------------------
            # Respect scope controller
            # ----------------------------------
            try:
                if not scope_controller.is_in_scope(new_url):
                    continue
            except Exception:
                continue

            # ----------------------------------
            # Deduplication
            # ----------------------------------
            if new_url in visited:
                continue

            queue.append((new_url, current_depth + 1))

    log_info(f"[Crawler] Crawl finished. URLs collected: {len(discovered)}")

    return discovered