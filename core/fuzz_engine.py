import requests
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
from core.fuzz_payloads import COMMON_PAYLOADS


def fuzz_parameter(url, param):

    results = []

    parsed = urlparse(url)
    qs = parse_qs(parsed.query)

    for payload in COMMON_PAYLOADS:

        qs[param] = payload

        new_query = urlencode(qs, doseq=True)

        fuzz_url = urlunparse(
            parsed._replace(query=new_query)
        )

        try:

            r = requests.get(fuzz_url, timeout=8)

            if payload in r.text:
                results.append(
                    {
                        "type": "reflection",
                        "parameter": param,
                        "payload": payload,
                        "url": fuzz_url
                    }
                )

        except Exception:
            pass

    return results