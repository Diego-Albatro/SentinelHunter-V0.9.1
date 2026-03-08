import re


class JSParamMiner:

    PARAM_PATTERNS = [

        # URL parameters in JS
        re.compile(r'[?&]([a-zA-Z0-9_\-]{2,30})='),

        # fetch("/api?param=")
        re.compile(r'[?]([a-zA-Z0-9_\-]{2,30})='),

        # axios / fetch params object
        re.compile(r'["\']([a-zA-Z0-9_\-]{2,30})["\']\s*:'),

        # query param building
        re.compile(r'([a-zA-Z0-9_\-]{2,30})\s*=\s*["\']'),

        # JSON style params
        re.compile(r'["\']([a-zA-Z0-9_\-]{2,30})["\']\s*=')
    ]

    @classmethod
    def extract(cls, js_content):

        params = set()

        if not js_content:
            return []

        for pattern in cls.PARAM_PATTERNS:

            try:
                matches = pattern.findall(js_content)
            except Exception:
                continue

            for m in matches:

                if len(m) < 2:
                    continue

                if m.lower() in [
                    "true",
                    "false",
                    "null",
                    "json",
                    "data",
                    "type"
                ]:
                    continue

                params.add(m)

        return list(params)