# core/scope.py

from urllib.parse import urlparse


class ScopeController:
    """
    Controls whether a URL is inside the allowed scan scope.
    Prevents scanning external domains or invalid schemes.
    """

    def __init__(self, base_target: str, allow_subdomains: bool = True):
        parsed = urlparse(base_target)
        self.scheme = parsed.scheme
        self.base_domain = parsed.hostname
        self.allow_subdomains = allow_subdomains

    def in_scope(self, url: str) -> bool:
        try:
            parsed = urlparse(url)

            # Allow only HTTP/HTTPS
            if parsed.scheme not in ("http", "https"):
                return False

            host = parsed.hostname
            if not host:
                return False

            # Exact match
            if host == self.base_domain:
                return True

            # Optional subdomain support
            if self.allow_subdomains and host.endswith("." + self.base_domain):
                return True

            return False

        except Exception:
            return False
