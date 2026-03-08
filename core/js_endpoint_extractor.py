
import re
from urllib.parse import urljoin


class JSEndpointExtractor:

    PATTERNS = [
        r'fetch\(["\']([^"\']+)["\']',
        r'axios\.get\(["\']([^"\']+)["\']',
        r'axios\.post\(["\']([^"\']+)["\']',
        r'\$\.get\(["\']([^"\']+)["\']',
        r'\$\.post\(["\']([^"\']+)["\']',
        r'["\'](/api/[^"\']+)["\']',
        r'["\'](/v[0-9]+/[^"\']+)["\']'
    ]

    @staticmethod
    def extract(js_content, base_url):

        endpoints = set()

        for pattern in JSEndpointExtractor.PATTERNS:

            matches = re.findall(pattern, js_content)

            for m in matches:

                if m.startswith("http"):
                    endpoints.add(m)
                else:
                    endpoints.add(urljoin(base_url, m))

        return list(endpoints)