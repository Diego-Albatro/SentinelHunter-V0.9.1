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

    def discover(self, url, max_tests=None, max_findings=6):

        params = self.load_wordlist()

        if max_tests is not None:
            params = params[:max_tests]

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
        baseline_path = urlparse(baseline_final_url).path or parsed.path or "/"
        normalized_baseline = " ".join(baseline_body.split())
        normalized_baseline_len = len(normalized_baseline)

        candidate_buckets = {}
        candidate_order = []

        # --------------------------------------
        # Parameter probing
        # --------------------------------------

        for param in params:

            # Stop early once enough params found
            if len(discovered) >= max_findings:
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
                final_url = resp.get("url", test_url)

                # --------------------------------------
                # Detection heuristics (strong signals)
                # --------------------------------------

                final_path = urlparse(final_url).path or parsed.path or "/"
                normalized_body = " ".join(body.split())
                normalized_len = len(normalized_body)

                status_changed = status != baseline_status

                # Only treat as redirect if path really changed
                redirect_changed = final_path != baseline_path

                length_diff = abs(normalized_len - normalized_baseline_len)
                length_changed = length_diff > max(180, int(normalized_baseline_len * 0.20))

                reflection = marker in body

                # Strong signals only:
                # - status change
                # - redirect/path change
                # Length-only changes are too noisy on dynamic pages, so they must
                # reproduce on a second probe before being accepted.
                strong_signal = status_changed or redirect_changed

                if not strong_signal and length_changed:
                    try:
                        confirm_marker = f"PDISC_{param}_67890"
                        confirm_query = urlencode({param: confirm_marker})
                        confirm_url = urlunparse(parsed._replace(query=confirm_query))

                        confirm_resp = self.request_engine.get(confirm_url)

                        if confirm_resp:
                            confirm_status = confirm_resp.get("status_code", 0)
                            confirm_body = confirm_resp.get("body", "")
                            confirm_final_url = confirm_resp.get("url", confirm_url)
                            confirm_final_path = urlparse(confirm_final_url).path or parsed.path or "/"
                            confirm_normalized_body = " ".join(confirm_body.split())
                            confirm_normalized_len = len(confirm_normalized_body)

                            confirm_status_changed = confirm_status != baseline_status
                            confirm_redirect_changed = confirm_final_path != baseline_path
                            confirm_length_diff = abs(confirm_normalized_len - normalized_baseline_len)
                            confirm_length_changed = confirm_length_diff > max(
                                180, int(normalized_baseline_len * 0.20)
                            )

                            similar_lengths = abs(confirm_normalized_len - normalized_len) <= max(
                                120, int(normalized_len * 0.10)
                            )

                            if confirm_status_changed or confirm_redirect_changed:
                                strong_signal = True
                            elif confirm_length_changed and similar_lengths:
                                strong_signal = True

                    except Exception:
                        pass

                # Reflection remains supporting-only and does not promote a parameter.
                if strong_signal:
                    signature = (status, final_path, normalized_len // 100)
                    candidate_buckets.setdefault(signature, []).append(param)
                    candidate_order.append((param, signature))
                        
            except Exception:
                continue

        for param, signature in candidate_order:

            # Drop generic behaviors shared by many random params
            if len(candidate_buckets.get(signature, [])) != 1:
                continue

            if param not in discovered:
                log_info(f"[ParamDiscovery] Possible parameter discovered: {param}")
                discovered.append(param)

                if len(discovered) >= max_findings:
                    break 

        return discovered