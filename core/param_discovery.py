from urllib.parse import urlencode, urlparse, urlunparse
from core.logger import log_info


class ParamDiscovery:

    def __init__(self, request_engine, wordlist_path="core/wordlists/common_params.txt"):
        self.request_engine = request_engine
        self.wordlist_path = wordlist_path

    def load_wordlist(self):
        try:
            with open(self.wordlist_path, encoding="utf-8") as f:
                return [w.strip() for w in f if w.strip()]
        except Exception:
            return []

    def discover(self, url):

        params = self.load_wordlist()
        discovered = []

        parsed = urlparse(url)

        log_info(f"[ParamDiscovery] Testing {len(params)} parameters")

        # --------------------------------------
        # Baseline request
        # --------------------------------------

        baseline = self.request_engine.get(url)
        if not baseline:
            return discovered

        baseline_status = baseline.get("status_code", 0)
        baseline_body = baseline.get("body", "")
        baseline_len = len(baseline_body)
        baseline_final_url = baseline.get("url", url)

        # --------------------------------------
        # Parameter probing
        # --------------------------------------

        for param in params:

            # Stop early once enough params found
            if len(discovered) >= 6:
                break

            try:

                marker = f"PDISC_{param}_12345"
                test_query = urlencode({param: marker})
                test_url = urlunparse(parsed._replace(query=test_query))

                resp = self.request_engine.get(test_url)

                if not resp:
                    continue

                status = resp.get("status_code", 0)
                body = resp.get("body", "")
                body_len = len(body)
                final_url = resp.get("url", test_url)

                # --------------------------------------
                # Detection heuristics (strong signals)
                # --------------------------------------

                status_changed = status != baseline_status
                redirect_changed = final_url != baseline_final_url

                length_diff = abs(body_len - baseline_len)
                length_changed = length_diff > max(120, baseline_len * 0.15)

                reflection = f"PDISC_{param}_12345" in body

                reflection = marker in body

                if status_changed or redirect_changed or length_changed or reflection:

                    if param not in discovered:

                        log_info(f"[ParamDiscovery] Possible parameter discovered: {param}")
                        discovered.append(param)

            except Exception:
                continue

        return discovered