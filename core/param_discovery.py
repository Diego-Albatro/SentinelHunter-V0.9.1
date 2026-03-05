from urllib.parse import urlencode, urlparse, urlunparse
from core.logger import log_info


class ParamDiscovery:

    def __init__(self, request_engine, wordlist_path="core/wordlists/common_params.txt"):
        self.request_engine = request_engine
        self.wordlist_path = wordlist_path

    def load_wordlist(self):

        try:
            with open(self.wordlist_path) as f:
                return [w.strip() for w in f if w.strip()]
        except Exception:
            return []

    def discover(self, url):

        params = self.load_wordlist()

        discovered = []

        parsed = urlparse(url)

        log_info(f"[ParamDiscovery] Testing {len(params)} parameters")

        for param in params:

            test_query = urlencode({param: "1"})

            test_url = urlunparse(parsed._replace(query=test_query))

            resp = self.request_engine.get(test_url)

            if not resp:
                continue

            status = resp.get("status_code", 0)

            # simple heuristic
            if status not in (404, 400):

                log_info(f"[ParamDiscovery] Possible parameter discovered: {param}")

                discovered.append(param)

        return discovered